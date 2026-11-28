# 9. Laboratório prático em Java + Spring Boot: desenvolvimento seguro

> **Aviso:** o projeto [`laboratorio-desenvolvimento-seguro/`](laboratorio-desenvolvimento-seguro) contém uma API **propositalmente vulnerável**. Rode somente na sua máquina, nunca exponha em rede ou Internet.

## 9.1 O que é o projeto

Nos módulos 2 a 4 o laboratório mostrava a **falha**. Aqui ele mostra a **correção** de cada tópico do módulo 5, com **duas versões da mesma API** lado a lado e os mesmos testes rodando nas duas.

Stack: **Java 25**, **Spring Boot 4.2**, **Spring JDBC (`JdbcClient`)**, **Bean Validation**, **BCrypt** (`spring-security-crypto`), **OWASP Java HTML Sanitizer** e **H2 em memória**.

| Tópico | Falha na `/vulneravel` | Defesa na `/seguro` |
|---|---|---|
| **1 Validação** | `quantidade = -5` gera pedido negativo; tipo errado dá 500 com pilha | `@Valid` + `@Min/@Max` → **400** genérico |
| **2 SQL Injection** | `LIKE '%` + busca + `%'` e `ORDER BY` concatenados | `LIKE ?` + **allowlist** de coluna/direção + limite de tamanho |
| **3 XSS** | HTML montado com o comentário cru | **Output encoding** (`HtmlUtils`), **sanitizador** para HTML permitido e **CSP** |
| **4 Senhas** | Texto puro no banco e na resposta do login | **BCrypt** (salt), nenhuma senha/hash em resposta, política de senha |
| **5 MFA** | Admin entra só com a senha | **TOTP**: 202 no 1º fator, código de **uso único**, limite de tentativas |
| **6 API** | Sem limite de tentativas; BOLA, BFLA, BOPLA; erros detalhados | **429** + `Retry-After`; dono do pedido; perfil da sessão; DTOs; erros genéricos |

Contas de teste (as mesmas nas duas versões):

| Usuário | Senha | Perfil | Observação |
|---|---|---|---|
| admin | `Adm!n#2024` | ADMIN | Na versão **segura** tem **MFA** ativo (segredo de laboratório `JBSWY3DPEHPK3PXP`) |
| maria | `abc123` | USER | Pedido 100 |
| joao | `senha456` | USER | Pedidos 101 e 102 |

> As senhas de teste são curtas de propósito. A **política** (mínimo de 12 caracteres) vale para **novos cadastros**; o `Seeder` grava os hashes diretamente.

## 9.2 Como executar

Pré-requisitos: **JDK 25** e **Maven 3.9+**.

```bash
cd modulo-05-desenvolvimento-seguro/laboratorio-desenvolvimento-seguro
mvn spring-boot:run      # http://localhost:8080
mvn test                 # 39 testes
```

Se a 8080 estiver ocupada: `mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080`.

## 9.3 Endpoints (prefixo `/vulneravel` ou `/seguro`)

| Método | Rota | Tópico |
|---|---|---|
| `POST` | `/auth/login` · `/auth/logout` | 4, 5, 6 |
| `POST` | `/auth/mfa` · `/mfa/ativar` · `/mfa/confirmar` | 5 (somente `/seguro`) |
| `POST` | `/cadastro` | 1, 4 |
| `GET` | `/produtos?busca=&ordenar=&direcao=` | 2 |
| `POST` | `/pedidos` · `GET /pedidos/{id}` | 1, 6 |
| `PUT` | `/perfil` | 6 |
| `GET` | `/admin/usuarios` | 6 |
| `GET/POST` | `/comentarios` · `GET /comentarios.html` | 3 |
| `GET` | `/seguro/comentarios-ricos.html` | 3 (sanitizador) |

Rotas **auxiliares** do laboratório (`/api/lab/*`, não fazem parte das APIs testadas):

| Rota | Função |
|---|---|
| `POST /api/lab/reset` | Restaura os dados e zera os contadores de tentativas |
| `GET /api/lab/banco` | Mostra o que está gravado: texto puro x hash |
| `GET /api/lab/hash?senha=...` | SHA-256 (sempre igual) x BCrypt (salt diferente a cada chamada) |
| `GET /api/lab/totp?usuario=admin` | Simula o **aplicativo autenticador**: devolve o código atual |

## 9.4 O painel (`/`)

Uma aba por tópico. As abas 1, 2 e 6 rodam uma tabela de casos **nas duas versões** e dão o veredito:

- 🟥 **FALHA ENCONTRADA**: o teste explorou a falha;
- 🟩 **PROTEGIDO**: a defesa funcionou;
- 🟨 **INESPERADO**: resultado contrário ao esperado para aquela versão.

| Aba | O que mostra |
|---|---|
| **1 Validação** | `-5`, `0`, `100000`, `"abc"`, campo ausente, JSON malformado e o caso válido (controle) |
| **2 SQL Injection** | Busca normal, `'`, `' OR '1'='1`, `UNION`, `ORDER BY` inválido e com expressão (`-preco`), mais um campo para você testar |
| **3 XSS** | Publica o mesmo comentário nas duas versões e mostra cada página **renderizada** (iframe `sandbox`, sem scripts) e o **código-fonte** |
| **4 Senhas** | Tabelas `users_vuln` x `users_seg`, demonstração de hash/salt e cadastro nas duas versões |
| **5 MFA** | Roteiro: senha → 202 → acesso bloqueado → código errado → código do app → acesso → **reuso** do código |
| **6 API** | Limite de tentativas (429), BOLA, BFLA (com e sem login), BOPLA, exposição de dados, headers |

> O painel monta tudo com `textContent`: nada que vem do servidor vira HTML na tela. As páginas de XSS ficam em `iframe sandbox` sem `allow-scripts`.

## 9.5 Onde está a diferença no código

### Validação (tópico 1)

```java
// ❌ nenhum limite: quantidade negativa, nula ou de outro tipo chega à regra de negócio
record PedidoVulneravel(Long produtoId, Integer quantidade) {}

// ✅ DTO com as regras; @Valid no controller devolve 400 antes de executar qualquer coisa
record PedidoSeguro(@NotNull @Positive Long produtoId, @NotNull @Min(1) @Max(10) Integer quantidade) {}
```

### SQL Injection (tópico 2)

```java
// ❌ valor E estrutura concatenados
"SELECT ... WHERE nome LIKE '%" + busca + "%' ORDER BY " + ordenar + " " + direcao

// ✅ valor parametrizado; estrutura por allowlist (o cliente escolhe uma CHAVE, o servidor monta o SQL)
String coluna = COLUNAS_ORDENAVEIS.contains(ordenar) ? ordenar : "nome";
String dir = "desc".equalsIgnoreCase(direcao) ? "DESC" : "ASC";
jdbc.sql("... WHERE LOWER(nome) LIKE ? ORDER BY " + coluna + " " + dir).param("%" + busca.toLowerCase() + "%")
```

### XSS (tópico 3)

```java
// ❌ o dado vira marcação
sb.append("<p>").append(c.texto()).append("</p>");

// ✅ encoding na saída
sb.append("<p>").append(HtmlUtils.htmlEscape(c.texto())).append("</p>");

// ✅ quando HTML é necessário: allowlist de tags/atributos e só https
new HtmlPolicyBuilder().allowElements("b","i","em","strong","p","ul","ol","li","br","a")
        .allowAttributes("href").onElements("a").allowUrlProtocols("https").toFactory().sanitize(texto);
```

E o header `Content-Security-Policy: default-src 'none'; script-src 'none'...` em todas as respostas de `/seguro/**`.

### Senhas (tópico 4)

```java
// ❌ texto puro
repo.insertVulnUser(nome, senha, "USER", email);   // e a resposta devolve a senha

// ✅ hash com salt aleatório embutido
repo.insertSecUser(nome, encoder.encode(senha), "USER", email);   // BCrypt, custo configurável
boolean ok = encoder.matches(informada, hashDoBanco);

// ✅ usuário inexistente também gasta o mesmo tempo (evita enumeração por tempo de resposta)
encoder.matches(senha, usuario.map(SecUser::passwordHash).orElse(hashFalso))
```

### MFA (tópico 5)

```java
// código = HMAC-SHA1(segredo, passo de 30 s) truncado em 6 dígitos (RFC 6238)
long passo = Instant.now().getEpochSecond() / 30;

// aceita passo atual ±1 e SÓ passos maiores que o último usado: cada código vale uma vez
for (long p = atual - 1; p <= atual + 1; p++)
    if (p > ultimoPassoUsado && iguais(codigo(segredo, p), informado)) return p;
```

Fluxo do login seguro: senha correta → **sessão parcial** (`seg.preauth`, sem acesso a nada) → código válido → **nova sessão** completa (`seg.usuario`). O código do TOTP foi escrito **do zero apenas para ensino** (há testes com os vetores oficiais da RFC 6238). Em produção use uma biblioteca madura ou um provedor de identidade, e guarde o segredo **criptografado**.

### API (tópico 6)

```java
// ❌ confia no id da URL, e devolve a entidade inteira
repo.findOrderById(id);

// ✅ filtra pelo dono usando a identidade da SESSÃO; 404 também para o pedido de outro usuário
repo.findOrderByIdAndUser(id, usuario.id());

// ✅ rate limiting: 5 falhas em 15 min por usuário+IP → 429 + Retry-After
if (limiter.bloqueado(chave)) return 429;
```

Também: perfil de **ADMIN** vindo da sessão, DTO de perfil **sem `role`**, erros genéricos (detalhe só no log) e headers de segurança.

## 9.6 Limites do laboratório (o que ele **não** faz)

| Simplificação | Em produção |
|---|---|
| Contador de tentativas **em memória** | Compartilhado (Redis) ou no gateway |
| IP via `getRemoteAddr()` | Atrás de proxy, use o IP real só de proxy **confiável** |
| Bloqueio por usuário+IP | Pondere o risco de **trancar a conta alheia**; combine com atraso progressivo/CAPTCHA |
| Segredo TOTP em texto na tabela | Gravar **criptografado** |
| TOTP escrito à mão | Biblioteca madura ou provedor de identidade |
| Sessão em memória com cookie | Considere JWT/OAuth2 conforme o caso (tópico 6) |
| H2 console, `/api/lab/*` abertos | **Nunca** em produção |
| Sem códigos de recuperação do MFA | Gerar na ativação, guardar com **hash** |
| Sem CSRF token | Necessário para cookies de sessão em aplicações reais |

## 9.7 Roteiro sugerido para a aula

1. Abra o **painel** e rode **1 Validação**. Mostre a coluna vulnerável vermelha e a segura verde.
2. **2 SQL Injection**: rode os casos, depois use o campo livre para propor suas próprias cargas.
3. **3 XSS**: compare o código-fonte das três páginas. Mostre o `&lt;` e o `<b>` preservado só pelo sanitizador.
4. **4 Senhas**: abra o **Console H2** ao lado e mostre `USERS_VULN` x `USERS_SEG`; use a demonstração de hash para mostrar o **salt**.
5. **5 MFA**: execute o roteiro e mostre o código mudando no botão do "app".
6. **6 API**: execute os casos e conecte cada linha com um teste do módulo 4.
7. Abra o código e mostre **o diff** entre `VulnerableController` e `SecureController`.
8. Rode `mvn test` e mostre que as duas colunas viram **testes de regressão**.

## 9.8 Atividades sugeridas

1. Aumente o custo do BCrypt (`app.bcrypt-cost`) e **meça** o tempo do login. Qual a troca entre segurança e experiência?
2. Faça a política de senha **rejeitar** senhas que contenham o nome do usuário e escreva o teste.
3. Faça o `RateLimiter` aplicar **atraso progressivo** (1 s, 2 s, 4 s) antes do bloqueio total.
4. Adicione **códigos de recuperação** ao MFA (gerados na ativação, guardados com **hash**, uso único).
5. Faça o `/seguro/auth/mfa` registrar em log (sem o código) cada falha e o IP.
6. **Desafio:** adicione um token anti-CSRF ao `PUT /seguro/perfil`.
7. **Desafio:** troque a sessão por **JWT** com validade curta e revogação, e discuta o que mudou no logout.
8. **Reflexão:** por que o caso do `UNION` na versão segura recebe `400` e não `200` com lista vazia? Esse `400` é a defesa **principal**?
