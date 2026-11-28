# 8. Resumo, checklist e glossário

## 8.1 O módulo em uma página

```text
VALIDAÇÃO DE ENTRADA
  Tudo que vem do cliente é não confiável
  Valide NO SERVIDOR: tipo, formato, tamanho, faixa, valores permitidos (allowlist)
  Bean Validation + DTOs com só os campos permitidos
  Importante, mas NUNCA a única camada

SQL INJECTION
  Causa: dados e comando misturados
  Correção: consultas parametrizadas (PreparedStatement, JdbcClient, JPA com parâmetros)
  Estrutura (tabela, coluna, ORDER BY) → allowlist
  Camadas: privilégio mínimo, erros genéricos

XSS
  Causa: dado interpretado como código pelo navegador
  Correção principal: OUTPUT ENCODING conforme o contexto (th:text, textContent)
  HTML permitido → sanitizador com allowlist
  Camadas: CSP, HttpOnly, nosniff

SENHAS
  Nunca em texto puro; só HASH + SALT
  Algoritmos lentos: Argon2id, BCrypt (não MD5/SHA puro)
  Hash ≠ criptografia (uma via x duas vias)

MFA
  Fatores de categorias diferentes: saber, ter, ser
  TOTP: segredo compartilhado + tempo → código de 6 dígitos
  Passkeys > app autenticador > push > SMS
  Obrigatório em contas administrativas e ações sensíveis

APIs
  Autenticar → autorizar (função, objeto, propriedade) → validar → limitar → responder o mínimo
  Tokens com validade curta e assinatura validada
  Rate limiting (429), negar por padrão, CORS restrito, erros genéricos
```

## 8.2 Conexão com os módulos anteriores

| Falha encontrada | Módulo | Defesa neste módulo |
|---|---|---|
| SQL Injection | 2 | Parametrização (tópico 2) |
| XSS | 3 | Output encoding, sanitização, CSP (tópico 3) |
| IDOR / controle de acesso | 3 | Autorização por objeto e função (tópico 6) |
| Enumeração de usuários | 4 | Mensagem única, tempo constante (tópicos 4 e 6) |
| Cookie previsível, sessão | 4 | Sessão no servidor, tokens, flags (tópico 6) |
| Mass assignment, preço do cliente | 4 | DTOs e validação (tópicos 1 e 6) |
| Senha na resposta / em texto puro | 2, 4 | Hash e DTO de resposta (tópicos 4 e 6) |
| Força bruta de login | 4 | Rate limiting e MFA (tópicos 5 e 6) |

## 8.3 Checklist do desenvolvedor

### Entrada

- [ ] Toda entrada é validada **no servidor** (corpo, query, path, headers, arquivos)?
- [ ] Uso **allowlist** (tipo, formato, tamanho, faixa)?
- [ ] DTOs de entrada contêm **somente** os campos permitidos?
- [ ] Erros de validação devolvem `400`, sem detalhes internos?

### Banco de dados

- [ ] **Nenhuma** consulta é montada por concatenação com dados do usuário?
- [ ] Nome de tabela/coluna/ordenação vindo do cliente passa por allowlist?
- [ ] O usuário do banco tem **privilégio mínimo**?
- [ ] Erros do banco **não** chegam ao cliente?

### Saída e navegador

- [ ] Toda saída é **codificada** conforme o contexto (`th:text`, `textContent`)?
- [ ] HTML permitido passa por **sanitizador** com allowlist?
- [ ] Existe **CSP**, `X-Content-Type-Options` e demais headers?
- [ ] Cookies de sessão têm `HttpOnly`, `Secure` e `SameSite`?

### Senhas e autenticação

- [ ] Senhas armazenadas com **Argon2id/BCrypt** (hash + salt)?
- [ ] Mensagem de login é **a mesma** para usuário inexistente e senha errada?
- [ ] Há **limite de tentativas** (`429`)?
- [ ] MFA disponível e **obrigatório** para administradores?
- [ ] Recuperação de senha por **token de uso único e expiração**?
- [ ] Sessão é **invalidada** no logout e renovada no login?

### API

- [ ] **Toda** rota exige autenticação (exceto as públicas explícitas)?
- [ ] Autorização verificada por **função, objeto e propriedade**?
- [ ] Respostas são **DTOs mínimos** (sem senha, hash, tokens)?
- [ ] Listas têm **paginação**?
- [ ] Tokens têm **validade curta** e a assinatura é validada?
- [ ] CORS restrito; Swagger, `/actuator` e `h2-console` fechados em produção?

### Processo

- [ ] Existem **testes automatizados** para cada controle?
- [ ] Segredos estão **fora do código**?
- [ ] Dependências são **atualizadas** e verificadas?
- [ ] Logs registram eventos de segurança, **sem** dados sensíveis?

## 8.4 Glossário

| Termo | Significado |
|---|---|
| **Allowlist** | Lista do que é permitido; o resto é rejeitado |
| **Blocklist** | Lista do que é proibido; sempre incompleta |
| **Validação** | Aceitar ou rejeitar um dado conforme regras |
| **Sanitização** | Remover ou ajustar partes perigosas de um dado |
| **Encoding / Escaping** | Converter caracteres especiais para que sejam tratados como texto |
| **Bean Validation** | Especificação Java de validação por anotações (`@NotNull`, `@Size`...) |
| **DTO** | *Data Transfer Object*: objeto só com os campos de entrada/saída de um caso de uso |
| **Mass assignment** | Cliente define campos que não deveria (ex.: `role`) |
| **Consulta parametrizada** | SQL com marcadores (`?`) e valores enviados separadamente |
| **PreparedStatement** | API JDBC para consultas parametrizadas |
| **CSP** | *Content-Security-Policy*: limita de onde scripts podem vir |
| **Hash** | Função de uma via que gera uma "impressão" de tamanho fixo |
| **Salt** | Valor aleatório por usuário misturado à senha antes do hash |
| **Pepper** | Segredo global, fora do banco, misturado ao hash |
| **BCrypt / Argon2id** | Algoritmos lentos, próprios para armazenar senhas |
| **Rainbow table** | Tabela pré-calculada de hashes de senhas comuns |
| **Credential stuffing** | Testar credenciais vazadas em outros serviços |
| **MFA** | Autenticação com dois ou mais fatores de categorias diferentes |
| **TOTP** | Código de uso único baseado em tempo (RFC 6238) |
| **FIDO2 / Passkey** | Autenticação por chave criptográfica atrelada ao domínio, resistente a phishing |
| **SIM swap** | Transferência fraudulenta do número de celular da vítima |
| **MFA fatigue** | Disparar muitas notificações até o usuário aprovar |
| **JWT** | Token assinado com *claims* em JSON (payload legível, não criptografado) |
| **Bearer token** | Token enviado no header `Authorization` |
| **OAuth 2.0 / OIDC** | Padrões de autorização delegada e de identidade |
| **BOLA** | Falha de autorização no nível do **objeto** (IDOR) |
| **BFLA** | Falha de autorização no nível da **função** |
| **BOPLA** | Falha de autorização no nível da **propriedade** (exposição excessiva, mass assignment) |
| **Rate limiting** | Limitar a quantidade de requisições em um período |
| **`429`** | *Too Many Requests* |
| **CORS** | Regras de que origens podem chamar a API pelo navegador |
| **Privilégio mínimo** | Dar apenas as permissões necessárias |
| **Defesa em camadas** | Várias proteções sobrepostas: se uma falha, outra segura |

## 8.5 Perguntas frequentes

**"Se eu validar tudo, ainda preciso parametrizar?"**
Sim. Texto livre precisa aceitar caracteres especiais. Parametrizar é o que separa dado de comando.

**"Qual é melhor: BCrypt ou Argon2id?"**
Argon2id é a recomendação atual da OWASP. BCrypt segue aceitável e é muito usado. Mais importante do que a escolha: **custo adequado**, salt e nunca MD5/SHA puro.

**"Posso criptografar as senhas em vez de usar hash?"**
Não. Quem tem a chave lê todas. Senha só precisa ser **conferida**, não recuperada.

**"O salt precisa ficar escondido?"**
Não. Ele fica junto do hash. O que importa é ser único e aleatório.

**"MFA por SMS é inútil?"**
Não, é melhor que nada. Mas é o elo mais fraco; prefira app autenticador ou passkeys, sobretudo para contas sensíveis.

**"JWT é mais seguro que sessão?"**
Depende. JWT é conveniente para APIs, mas **revogar** é mais difícil e o payload é público. Sessão no servidor é simples e revogável. Escolha pela necessidade, e faça bem feito.

**"O `HttpOnly` resolve XSS?"**
Não. Só impede a leitura do cookie por script; o XSS ainda age em nome do usuário. A defesa é o **encoding**.

**"Rate limiting no código ou no gateway?"**
O ideal é nos dois: gateway/WAF para abuso geral e regras de negócio na aplicação (por conta, por rota).

## 8.6 Referências para aprofundar

- OWASP Top 10: <https://owasp.org/www-project-top-ten/>
- OWASP API Security Top 10: <https://owasp.org/API-Security/>
- OWASP Cheat Sheet Series: <https://cheatsheetseries.owasp.org/>
  - Input Validation, SQL Injection Prevention, XSS Prevention, Password Storage, Multifactor Authentication, REST Security, JWT for Java
- OWASP ASVS (padrão de verificação): <https://owasp.org/www-project-application-security-verification-standard/>
- Spring Security (crypto, resource server): <https://docs.spring.io/spring-security/reference/>
- OWASP Java HTML Sanitizer: <https://github.com/OWASP/java-html-sanitizer>
- OWASP Java Encoder: <https://owasp.org/www-project-java-encoder/>
- RFC 6238 (TOTP): <https://datatracker.ietf.org/doc/html/rfc6238>
- Have I Been Pwned (senhas vazadas): <https://haveibeenpwned.com/>

## 8.7 Próximo módulo

**Módulo 6: Auditoria de Segurança e Projeto Final.**

Você tem agora o ciclo completo: **encontrar** (módulos 2 a 4) e **corrigir** (módulo 5). No módulo 6 vamos juntar tudo em uma **auditoria completa** de uma aplicação, partindo do zero: mapear, testar, identificar, corrigir e retestar.
