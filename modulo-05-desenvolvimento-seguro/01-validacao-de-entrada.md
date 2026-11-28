# 1. Validação de entrada

## 1.1 Por que validar dados?

Toda informação que chega à aplicação (corpo, URL, query string, headers, cookies, arquivos) é **controlada por quem a envia**. No módulo 4 você viu que, com um proxy, qualquer valor pode ser trocado. Validar significa **verificar se o dado é aceitável antes de usá-lo**.

Validação protege contra:

- dados malformados que causam **erros e falhas** (`500`, exceções, pilhas vazadas);
- valores absurdos que quebram **regras de negócio** (quantidade negativa, preço zero, idade `-5`);
- parte dos ataques de **injeção** (SQL, XSS, comandos), reduzindo a superfície.

```text
Cliente ──► [ VALIDAÇÃO ] ──► Regra de negócio ──► Banco
               │
               └─► rejeita com 400, sem processar
```

## 1.2 Validação no cliente x no servidor

| | Cliente (navegador) | Servidor |
|---|---|---|
| Serve para | **Experiência**: feedback rápido ao usuário | **Segurança**: garantir a regra |
| Pode ser ignorada? | **Sim**, com proxy, `curl` ou outro cliente | **Não**: roda onde o atacante não controla |
| Exemplo | `<input type="number" min="1" max="10">` | `if (quantidade < 1 \|\| quantidade > 10) → 400` |

```text
Validação no cliente   = conveniência
Validação no servidor  = segurança
```

> **Demonstração (módulo 4):** o campo `quantidade` limitado a 10 no HTML aceita `-5` quando você edita a requisição no Repeater. Só a validação do servidor barra.

## 1.3 O que validar

| Aspecto | Pergunta | Exemplo |
|---|---|---|
| **Tipo** | É do tipo esperado? | idade é número inteiro |
| **Formato** | Segue o padrão? | e-mail, CPF, data ISO |
| **Tamanho** | Está no limite? | nome de 1 a 100 caracteres |
| **Faixa** | Está no intervalo? | quantidade de 1 a 10 |
| **Valores permitidos** | Está na lista? | `status` ∈ {`ABERTO`, `PAGO`} |
| **Presença** | Obrigatório e preenchido? | senha não vazia |
| **Consistência** | Faz sentido junto com o resto? | data fim ≥ data início |

Exemplo da aula (idade esperada):

```text
30       → válida
abc      → inválida (não é número)
-5       → inválida (fora da faixa)
<texto>  → inválida (não é número)
999      → inválida (fora da faixa)
```

## 1.4 Lista de permissão x lista de bloqueio

| Abordagem | Como funciona | Problema |
|---|---|---|
| **Lista de bloqueio** (*blocklist*) | Rejeita o que é conhecido como perigoso (`<script>`, `'`, `--`) | Atacantes encontram variações (`<ScRiPt>`, codificações, outros vetores). **Sempre incompleta** |
| **Lista de permissão** (*allowlist*) | Aceita **somente** o que é conhecido como correto | Robusta: o que não foi previsto é rejeitado |

```java
// ❌ blocklist: tenta adivinhar o que é perigoso
if (nome.contains("<script>") || nome.contains("'")) rejeitar();

// ✅ allowlist: define o que é aceitável
Pattern NOME = Pattern.compile("^[\\p{L} '.-]{1,100}$");
if (!NOME.matcher(nome).matches()) rejeitar();
```

> **Cuidado com o apóstrofo:** "D'Ávila" e "O'Brien" são nomes reais. Bloquear `'` para "evitar SQL Injection" quebra usuários legítimos **e** não resolve o problema (a solução é parametrizar, tópico 2).

## 1.5 Validação, sanitização e codificação: não são a mesma coisa

| Conceito | O que faz | Quando |
|---|---|---|
| **Validação** | **Aceita ou rejeita** o dado | Na **entrada** |
| **Sanitização** | **Remove ou ajusta** partes perigosas | Quando é preciso aceitar conteúdo rico (HTML) |
| **Encoding / escaping** | Converte caracteres para que sejam tratados como **texto**, não como código | Na **saída**, conforme o contexto |

Cada um resolve um problema diferente. Os tópicos 2 e 3 mostram onde cada um entra.

## 1.6 Validação no Spring Boot (Bean Validation)

Dependência (`pom.xml`):

```xml
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-validation</artifactId>
</dependency>
```

Declare as regras no objeto recebido (DTO):

```java
import jakarta.validation.constraints.*;

public record PedidoRequest(
    @NotNull @Positive Long produtoId,
    @NotNull @Min(1) @Max(10) Integer quantidade,
    @Size(max = 200) String observacao
) {}

public record CadastroRequest(
    @NotBlank @Size(min = 3, max = 50) @Pattern(regexp = "^[a-zA-Z0-9_.-]+$") String usuario,
    @NotBlank @Email @Size(max = 120) String email,
    @NotBlank @Size(min = 12, max = 128) String senha
) {}
```

Ative a validação no controller com `@Valid`:

```java
@PostMapping("/pedidos")
ResponseEntity<?> criar(@Valid @RequestBody PedidoRequest req) {
    // aqui os dados já passaram pela validação
}
```

Trate o erro de forma **genérica e útil**, sem vazar detalhes internos:

```java
@ExceptionHandler(MethodArgumentNotValidException.class)
ResponseEntity<Map<String, Object>> invalido(MethodArgumentNotValidException ex) {
    var campos = ex.getBindingResult().getFieldErrors().stream()
        .collect(Collectors.toMap(FieldError::getField, FieldError::getDefaultMessage, (a, b) -> a));
    return ResponseEntity.badRequest().body(Map.of("erro", "dados inválidos", "campos", campos));
}
```

Validação de parâmetros de URL e query (`@RequestParam`, `@PathVariable`) exige `@Validated` na classe:

```java
@RestController
@Validated
class PedidoController {
    @GetMapping("/pedidos/{id}")
    Pedido buscar(@PathVariable @Positive Long id) { ... }
}
```

## 1.7 DTOs e *mass assignment*

No módulo 4 o campo extra `"role":"ADMIN"` virou administrador. A correção de validação começa por **não aceitar o que o cliente não deveria enviar**:

```java
// ❌ o cliente pode enviar role
record PerfilVulneravel(String email, String role) {}

// ✅ o DTO tem SOMENTE o que o cliente pode alterar
record PerfilSeguro(@Email String email) {}
```

Regra prática: **um DTO de entrada por caso de uso**, com apenas os campos permitidos. Nunca receba a entidade do banco direto.

## 1.8 Erros de validação

- Responda com **`400 Bad Request`** (ou `422`), nunca `500`.
- Mensagem **clara para o usuário**, **sem** stack trace, nome de classe ou SQL.
- **Não** reflita a entrada inválida de volta sem codificar (cuidado com XSS, módulo 3).
- Registre no **log** tentativas anômalas (muitos `400` seguidos podem indicar sondagem).

## 1.9 Limites da validação

> **A validação de entrada é importante, mas não deve ser tratada como única camada de proteção.**

- Um campo "texto livre" **precisa** aceitar muitos caracteres, inclusive `<`, `'` e `"`. A validação não consegue eliminar todo o risco: é preciso **parametrizar** (SQL) e **codificar a saída** (XSS).
- Validar é checar o **formato**; **autorização** é outra pergunta (o usuário **pode** acessar esse `id`?).
- Validar **depois** de decodificar e **normalizar** o dado (evite validar `%3Cscript%3E` e depois decodificar).

```text
Validar entrada  +  Parametrizar consultas  +  Codificar saída  +  Autorizar acesso
```

## 1.10 Resumo

- Tudo que vem do cliente é **não confiável**.
- Valide **no servidor**; no cliente é só conveniência.
- Prefira **allowlist**: tipo, formato, tamanho, faixa e valores permitidos.
- Use **Bean Validation** (`@Valid`) e **DTOs** com somente os campos permitidos.
- Responda `400` com mensagem genérica.
- Validação **reduz** o risco, mas **não substitui** parametrização, encoding e autorização.

**Próximo:** [2. Proteção contra SQL Injection](02-protecao-contra-sql-injection.md)
