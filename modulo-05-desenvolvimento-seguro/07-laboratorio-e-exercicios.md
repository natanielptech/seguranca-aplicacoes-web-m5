# 7. Laboratório e exercícios

> Execute o laboratório **somente** no ambiente do curso ou em instalação local própria.

## 7.1 Laboratório guiado: de vulnerável a seguro

Neste módulo você deixa de apenas **encontrar** e passa a **corrigir e provar**. Cada tarefa segue o ciclo:

```text
1. TESTAR a falha → 2. ENTENDER a causa → 3. CORRIGIR → 4. TESTAR de novo → 5. AUTOMATIZAR o teste
```

Use os projetos dos módulos anteriores (cada um tem versão `/vulneravel/**` e `/seguro/**`) e, para conferir suas correções, o projeto deste módulo ([`laboratorio-desenvolvimento-seguro`](laboratorio-desenvolvimento-seguro), guia em [09](09-laboratorio-java-desenvolvimento-seguro.md)). Faça as correções em **uma cópia da versão vulnerável**, sem olhar a versão segura, e compare no final.

| Tarefa | Projeto | Tópico |
|---|---|---|
| A. Validação de entrada | `laboratorio-testes` | 1 |
| B. SQL Injection | `laboratorio-sqli` | 2 |
| C. XSS | `laboratorio-xss` | 3 |
| D. Senhas com hash | qualquer um (usa a tabela `users`) | 4 |
| E. Limite de tentativas | `laboratorio-testes` | 6 |
| F. API: autorização e dados | `laboratorio-testes` | 6 |

---

### Tarefa A: validação de entrada

1. Na versão vulnerável, envie `POST /vulneravel/pedidos` com `"quantidade": -5` e com `"quantidade": "abc"`. Anote os status.
2. Crie um DTO `PedidoRequest` com `@NotNull`, `@Min(1)` e `@Max(10)`.
3. Adicione `@Valid` no controller e um `@ExceptionHandler` que devolva `400` com mensagem genérica.
4. **Reteste:** `-5`, `0`, `11`, `"abc"`, JSON inválido → todos devem dar **400**, sem stack trace.
5. **Entregável:** quadro "entrada → status antes → status depois".

### Tarefa B: SQL Injection

1. Reproduza o login com `' OR '1'='1' --` na versão vulnerável.
2. Troque a concatenação por `?` (JdbcClient `.param(...)`).
3. **Reteste** com `'`, `' OR '1'='1' --` e `admin' --` → todos devem dar **401**.
4. **Desafio:** um endpoint de busca com `ORDER BY` vindo do cliente. Use **allowlist** de colunas.
5. **Entregável:** trecho **antes/depois** do código e um teste automatizado de regressão.

### Tarefa C: XSS

1. Publique o comentário `<b>teste</b>` na versão vulnerável (aparece em negrito).
2. Corrija com `th:text` (ou `textContent` no front-end).
3. **Reteste:** o texto `<b>teste</b>` aparece **literal**.
4. **Desafio:** permitir `<b>` e `<i>` usando o **OWASP Java HTML Sanitizer** com allowlist, e provar que `<script>` e `onerror` são removidos.
5. **Entregável:** a política de sanitização e uma tabela de entradas x saídas.

### Tarefa D: senhas com hash

1. No console do H2, execute `SELECT name, password FROM users`. Descreva o problema.
2. Adicione `spring-security-crypto` e use `BCryptPasswordEncoder(12)` (ou o `DelegatingPasswordEncoder`).
3. Gere o hash das senhas no `data.sql`/na inicialização (não deixe texto puro).
4. Altere o login para `encoder.matches(...)`.
5. **Reteste:**
   - o banco mostra `$2a$...` (ilegível);
   - duas contas com a mesma senha têm hashes **diferentes**;
   - o login com a senha correta funciona e com a errada dá **401**;
   - a resposta do login **não** devolve senha nem hash.
6. **Desafio:** meça o tempo do login e justifique por que é "lento de propósito".

### Tarefa E: limite de tentativas

1. Com o Repeater (ou um laço no `curl`), envie 20 logins errados seguidos: nada barra.
2. Implemente um limite: **5 falhas em 15 minutos por conta + IP** (um `ConcurrentHashMap` simples ou a biblioteca Bucket4j).
3. A 6ª tentativa deve devolver **`429`** com `Retry-After`.
4. **Reteste:** o login **correto** também é bloqueado durante o bloqueio? Qual o risco disso (travar a conta de terceiros) e como mitigar?
5. **Entregável:** teste automatizado que prova o `429`.

### Tarefa F: API segura

Na API vulnerável, aplique em sequência e **reteste cada item**:

1. DTO de resposta **sem senha** (`UserView`).
2. Autorização por **dono** em `/pedidos/{id}` (→ `404` para outro dono).
3. Papel `ADMIN` em `/admin/**` vindo da **sessão**, nunca de cookie (→ `403`).
4. DTO de entrada **sem `role`** no `PUT /perfil`.
5. Preço **lido do banco** no `POST /pedidos`.
6. Erros genéricos (`400`/`500` sem detalhes).
7. **Entregável:** matriz "teste x resultado antes x resultado depois", como a do módulo 4.

---

## 7.2 Exercícios conceituais

1. Por que a validação no cliente **não** é um controle de segurança?
2. Dê um exemplo de dado que **passa** na validação e **ainda assim** causa SQL Injection se concatenado.
3. Por que bloquear o caractere `'` para "evitar SQL Injection" é uma má solução?
4. Dê duas coisas que **não** podem ser parametrizadas em uma consulta e diga como tratá-las com segurança.
5. Qual a diferença entre **validar**, **sanitizar** e **codificar (encoding)**? Quando cada um se aplica?
6. Por que o mesmo texto precisa de codificação diferente dentro de `<p>`, de `value="..."` e de `<script>`?
7. Qual a diferença entre **hash** e **criptografia**? Por que se usa hash para senhas?
8. Para que serve o **salt**? Ele precisa ser secreto?
9. Por que **SHA-256** puro não é adequado para senhas, mesmo sendo um bom hash?
10. Explique como um app autenticador e o servidor chegam ao **mesmo código** sem trocar nada no login.
11. O que torna um fluxo de MFA **inseguro** mesmo com TOTP? (cite dois pontos)
12. O JWT esconde os dados do payload? O que a assinatura garante?
13. Qual a diferença entre **BOLA**, **BFLA** e **BOPLA**? Dê um exemplo de cada no laboratório.
14. Por que devolver `404` em vez de `403` para um recurso de outro usuário?
15. Cite três controles de **rate limiting** e uma armadilha de cada abordagem.

## 7.3 Estudos de caso

### Caso 1: "Esqueci minha senha"

Um sistema oferece o botão "enviar minha senha por e-mail", e a senha chega igual à digitada.

- Que falha isso revela sobre o armazenamento?
- Como seria um fluxo de recuperação seguro?

### Caso 2: filtro de palavras

Uma equipe "resolveu" o XSS removendo a string `<script>` de todos os comentários. Um tester envia `<img src=x onerror=...>`.

- Por que o filtro falha?
- Qual a correção estrutural?

### Caso 3: API de aplicativo móvel

O app mostra só o nome e a foto do perfil, mas a API devolve também CPF, e-mail e `isAdmin`. O time diz que "o app não mostra".

- Qual risco da OWASP API Top 10?
- Como corrigir?

### Caso 4: MFA por SMS

O MFA de um banco usa SMS. Um atacante convence a operadora a transferir o número da vítima.

- Qual o nome do ataque?
- Que alternativas são mais resistentes?

## 7.4 Gabarito

**Conceituais**

1. O atacante controla o cliente: com proxy, `curl` ou outro programa, ignora o JavaScript. Só o servidor impõe a regra.
2. `' OR '1'='1' --` em um campo de texto livre ("nome") é válido como texto. Só a **parametrização** resolve.
3. Nomes legítimos têm apóstrofo (D'Ávila). Além de atrapalhar usuários, existem outras formas de injeção; a causa (concatenação) continua lá.
4. Nome de tabela/coluna e direção de ordenação (`ASC`/`DESC`). Use **allowlist** e monte o SQL a partir de valores **do servidor**.
5. Validar = aceitar/rejeitar (entrada). Sanitizar = remover o perigoso mantendo algum conteúdo (HTML permitido). Codificar = transformar em texto na **saída**, conforme o contexto.
6. Cada contexto tem caracteres especiais diferentes (`<` no corpo; `"` no atributo; `'`/`\` e `</script>` em JS). A codificação de um não protege o outro.
7. Hash é de uma via; criptografia é reversível com chave. Senha não precisa ser recuperada, só **conferida**.
8. Garante que hashes de senhas iguais sejam diferentes e derrota tabelas pré-calculadas. **Não** precisa ser secreto.
9. É rápido demais: permite bilhões de tentativas/s. Senhas pedem algoritmo **lento e configurável** (Argon2id, BCrypt).
10. Compartilham um **segredo** no cadastro; ambos calculam `HMAC(segredo, tempo/30s)` e truncam em 6 dígitos.
11. Ausência de limite de tentativas; código reutilizável; recuperação fraca; 2º fator não exigido em todos os endpoints; confiar em flag vinda do cliente.
12. Não: payload é só Base64URL. A assinatura garante **integridade e origem** (não foi alterado).
13. BOLA: `/pedidos/101` de outro dono. BFLA: `/admin/usuarios` como `USER`. BOPLA: `role` aceito no corpo ou senha na resposta.
14. `403` confirma que o recurso existe; `404` não revela nada.
15. Por IP (NAT/proxy compartilhado bloqueia inocentes; `X-Forwarded-For` falsificável); por conta (permite trancar a conta alheia); por rota (atacante muda de rota). Combine controles.

**Casos**

1. Armazenada em texto puro ou cifrada de forma reversível. Fluxo seguro: link com **token de uso único, aleatório e com expiração**, que permite **definir nova senha**; mensagem igual exista ou não a conta.
2. Blocklist é contornável (outros vetores, maiúsculas, codificações). Correção: **output encoding** + CSP (e sanitizador, se HTML for necessário).
3. Exposição excessiva de dados (BOPLA). Corrigir com **DTO de resposta** mínimo.
4. **SIM swap**. Usar app autenticador, **passkeys/FIDO2** ou chave de segurança.

## 7.5 Entrega: relatório curto do módulo

Gere um documento com:

```markdown
# Relatório: Desenvolvimento Seguro

## Tarefa X: <nome>
- **Falha encontrada:** ...
- **Causa:** ...
- **Código antes:** ...
- **Código depois:** ...
- **Reteste:** (tabela antes x depois)
- **Teste automatizado:** (nome do teste)
- **Camadas adicionais aplicadas:** ...
```

## 7.6 Critérios de autoavaliação

- [ ] Reproduzi a falha **antes** de corrigir.
- [ ] Corrigi a **causa**, não só o sintoma.
- [ ] Apliquei **mais de uma camada** (validação + parametrização, encoding + CSP...).
- [ ] **Retestei** com os mesmos casos e comparei.
- [ ] Escrevi **teste automatizado** para a regressão.
- [ ] Os erros não vazam informação.
- [ ] Nenhuma senha, hash ou segredo aparece em respostas ou logs.

**Próximo:** [8. Resumo e glossário](08-resumo-e-glossario.md)
