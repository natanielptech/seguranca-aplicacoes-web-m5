# 6. Segurança de APIs

> APIs são o que o navegador, o aplicativo móvel e o atacante com proxy usam. No módulo 4 você testou uma API na prática. Aqui estão os controles para fechá-la.

## 6.1 Fluxo de uma requisição segura

```text
Cliente
   ↓
API
   ↓
Autenticação      → quem é você?              (falha → 401)
   ↓
Autorização       → você PODE fazer isso?     (falha → 403 / 404)
   ↓
Validação         → o dado é aceitável?       (falha → 400)
   ↓
Limite de uso     → está abusando?            (falha → 429)
   ↓
Processamento
   ↓
Resposta          → só o necessário           (sem dados em excesso)
```

## 6.2 Principais riscos (OWASP API Security Top 10)

| Risco | Em português | Exemplo (laboratório) |
|---|---|---|
| **BOLA** | Autorização quebrada **no nível do objeto** | `GET /pedidos/101` (IDOR, módulo 3) |
| **Broken Authentication** | Autenticação quebrada | Cookie `sessao=maria` previsível |
| **BOPLA** | Autorização quebrada **no nível da propriedade** (exposição excessiva e *mass assignment*) | Resposta com a senha; `"role":"ADMIN"` aceito |
| **Unrestricted Resource Consumption** | Consumo irrestrito | Sem limite de tentativas ou de tamanho |
| **BFLA** | Autorização quebrada **no nível da função** | `/admin/usuarios` aberto a qualquer usuário |
| **Unrestricted Access to Sensitive Business Flows** | Abuso de fluxos de negócio | Comprar com `quantidade = -5` |
| **Security Misconfiguration** | Configuração insegura | Stack trace, `Server: Apache/...` |
| **Improper Inventory Management** | Inventário inadequado | APIs antigas (`/v1`) esquecidas no ar |

## 6.3 Autenticação de APIs

| Mecanismo | Quando usar | Observações |
|---|---|---|
| **Sessão com cookie** | Aplicações web no mesmo domínio | `HttpOnly`, `Secure`, `SameSite`; proteger contra CSRF |
| **Token Bearer / JWT** | APIs consumidas por apps, SPAs e outros serviços | Vai no header `Authorization: Bearer <token>` |
| **OAuth 2.0 / OpenID Connect** | Login com terceiros, acesso delegado | Use um provedor (Keycloak, Auth0...) em vez de implementar |
| **API Key** | Identificar um **sistema** cliente | Não identifica o usuário; trate como senha; rotação |
| **mTLS** | Comunicação entre serviços | Certificado nos dois lados |

Princípios:

- **Toda** rota exige autenticação, exceto as explicitamente públicas (negar por padrão).
- Sempre sobre **HTTPS**.
- **Nunca** coloque credenciais na URL (ficam em logs e históricos): use header.

## 6.4 Tokens

### Anatomia de um JWT

```text
eyJhbGciOiJIUzI1NiJ9 . eyJzdWIiOiJtYXJpYSIsInJvbGUiOiJVU0VSIn0 . 3a7f...
      cabeçalho                    payload (claims)                 assinatura
```

O payload é **apenas codificado em Base64URL**, **não é criptografado**: qualquer um lê. A **assinatura** garante que não foi alterado.

```json
{ "sub": "maria", "role": "USER", "iat": 1764300000, "exp": 1764303600 }
```

> **JWT não esconde dados.** Não coloque senha, CPF ou segredos no payload.

### Boas práticas com tokens

| Prática | Por quê |
|---|---|
| **Validade curta** (`exp`) + **refresh token** | Limita o dano de um token roubado |
| **Validar a assinatura** com algoritmo **fixo** no servidor | Nunca aceitar `alg: none` ou o algoritmo escolhido pelo cliente |
| Validar `exp`, `iss` (emissor) e `aud` (destinatário) | Impede uso de token de outro serviço |
| **Segredo forte** / chaves assimétricas (RS256/ES256) | HS256 com segredo fraco é quebrável por força bruta |
| **Revogação** (lista de bloqueio, rotação do refresh token) | O logout precisa ter efeito (teste J, módulo 4) |
| **Onde guardar no cliente** | Cookie `HttpOnly; Secure; SameSite` costuma ser mais seguro que `localStorage` (legível por XSS) |
| **Não confiar em claims não verificadas** | Dados de autorização vêm do token **validado** ou do banco |

### Spring: Resource Server (validação do JWT)

```java
@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
    http
      .authorizeHttpRequests(a -> a
          .requestMatchers("/publico/**").permitAll()
          .requestMatchers("/admin/**").hasRole("ADMIN")
          .anyRequest().authenticated())                     // negar por padrão
      .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()));
    return http.build();
}
```

## 6.5 Autorização: em **cada** recurso

Autenticar não basta. Para cada requisição, o servidor responde três perguntas:

| Nível | Pergunta | Falha clássica |
|---|---|---|
| **Função** (BFLA) | Este perfil pode chamar **esta rota**? | `/admin/*` aberto |
| **Objeto** (BOLA/IDOR) | Este usuário pode acessar **este registro**? | `/pedidos/101` de outro dono |
| **Propriedade** (BOPLA) | Pode **ler/alterar este campo**? | `role`, `preco`, `saldo` editáveis |

```java
// ❌ confiou no id da URL
Order o = repo.findOrderById(id);

// ✅ filtra pelo dono, usando a identidade da SESSÃO/TOKEN (nunca do corpo)
Order o = repo.findOrderByIdAndUser(id, usuarioAutenticado.id())
              .orElseThrow(() -> new ResponseStatusException(NOT_FOUND));
```

```java
// função: declarativa e centralizada
@PreAuthorize("hasRole('ADMIN')")
@GetMapping("/admin/usuarios") List<UserView> listar() { ... }

// objeto: regra explícita
@PreAuthorize("@pedidoPolicy.podeVer(#id, authentication)")
@GetMapping("/pedidos/{id}") Order buscar(@PathVariable Long id) { ... }
```

Dicas:

- Use **404** (em vez de 403) para objetos de outros usuários: não confirma que o recurso existe.
- Prefira **identificadores não sequenciais** (UUID) como camada extra, **mas nunca** como substituto da autorização.
- A identidade vem **sempre** do servidor (sessão/token), nunca de um campo enviado pelo cliente.

## 6.6 Exposição excessiva de dados

APIs tendem a devolver o objeto inteiro e deixar o front-end "esconder" o que não deve aparecer. **Quem usa o proxy vê tudo.**

```java
// ❌ devolve a entidade inteira (inclui password, role, tokens...)
return repo.findUserByName(name);

// ✅ DTO de resposta: SOMENTE o necessário
record UserView(Long id, String name, String email) {}
return new UserView(u.id(), u.name(), u.email());
```

Checklist da resposta:

- Sem **senhas/hashes**, tokens internos, chaves, IDs internos desnecessários.
- Sem dados de **outras pessoas**.
- **Paginação** obrigatória em listas (nunca `SELECT *` sem limite).
- Mensagens de erro **genéricas**, sem stack trace nem SQL.
- Sem headers que revelam tecnologia e versões (`Server`, `X-Powered-By`).

## 6.7 Validação de entrada em APIs

Aplique o tópico 1 em **todos** os pontos de entrada: corpo, query, path, headers.

- **DTO por caso de uso**, com `@Valid` (evita *mass assignment*).
- Limite de **tamanho** do corpo e de **uploads** (`spring.servlet.multipart.max-file-size`, `server.tomcat.max-http-form-post-size`).
- Rejeitar `Content-Type` inesperado (`415`).
- Valores de negócio vêm do servidor: o **preço vem do banco**, nunca do cliente (teste H do módulo 4).

## 6.8 Rate limiting (limite de requisições)

Impede abuso: força bruta de login, enumeração, raspagem de dados, esgotamento de recursos.

| Estratégia | Exemplo |
|---|---|
| **Por IP** | 100 requisições/minuto por IP |
| **Por usuário/chave** | 1000 requisições/hora por token |
| **Por rota sensível** | **5 tentativas de login/15 min** por conta **e** por IP |
| **Atraso progressivo** | 1 s, 2 s, 4 s... a cada falha |
| **Cotas de recurso** | Tamanho máximo do corpo, nº de itens por página, tempo máximo |

Resposta recomendada:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 60
```

Conceito de implementação (balde de fichas, por exemplo com a biblioteca Bucket4j):

```java
Bucket bucket = Bucket.builder()
    .addLimit(limit -> limit.capacity(5).refillIntervally(5, Duration.ofMinutes(15)))
    .build();

if (!bucket.tryConsume(1)) {
    return ResponseEntity.status(429).header("Retry-After", "900").build();
}
```

Cuidados:

- Em produção, o contador precisa ser **compartilhado** entre instâncias (Redis) ou aplicado no **gateway/WAF**.
- Atrás de proxy, use o IP **real** (`X-Forwarded-For` **só** de proxy confiável, ou o limite perde o sentido).
- Bloquear **apenas por conta** permite que um atacante **tranque** a conta de outro (DoS); combine com limite por IP e CAPTCHA/atraso.

## 6.9 Proteção de endpoints

| Controle | Detalhe |
|---|---|
| **Negar por padrão** | Rota nova nasce **protegida**; abrir é decisão explícita |
| **Menor privilégio** | Escopos/papéis mínimos |
| **CORS restrito** | Liste as origens permitidas; **nunca** `*` com credenciais |
| **CSRF** | Cookies de sessão exigem token anti-CSRF ou `SameSite`; APIs só com Bearer em header são menos expostas |
| **Métodos HTTP** | Habilite só o necessário (`TRACE`, `OPTIONS` desnecessários) |
| **Headers de segurança** | `X-Content-Type-Options`, `Cache-Control: no-store` em respostas sensíveis, HSTS |
| **Documentação/Actuator** | Swagger e `/actuator`, `h2-console` **desativados ou protegidos** em produção |
| **Versionamento e inventário** | Desligar versões antigas; saber quais APIs existem |
| **Logs e monitoramento** | Registrar `401`, `403`, `429`, `400` em excesso; alertar |
| **Segredos** | Chaves, senhas e tokens fora do código (variáveis de ambiente, *vault*) |
| **Dependências** | Atualizar e verificar vulnerabilidades (Dependabot, OWASP Dependency-Check) |

Exemplo de configuração de CORS restrita:

```java
@Bean
CorsConfigurationSource cors() {
    var c = new CorsConfiguration();
    c.setAllowedOrigins(List.of("https://app.exemplo.com"));   // nunca "*" com credenciais
    c.setAllowedMethods(List.of("GET", "POST"));
    c.setAllowCredentials(true);
    var s = new UrlBasedCorsConfigurationSource();
    s.registerCorsConfiguration("/api/**", c);
    return s;
}
```

## 6.10 Demonstração prática: API do laboratório

Usando as duas versões do `laboratorio-testes` (módulo 4):

| Passo | Vulnerável | Seguro |
|---|---|---|
| Sem login, `GET /pedidos` | (depende da rota) | **401** |
| Maria lê `/pedidos/101` | **200** (de outro usuário) | **404** |
| Maria chama `/admin/usuarios` | **200**, com senhas | **403** |
| `PUT /perfil` com `"role":"ADMIN"` | Promove | Campo ignorado |
| `POST /pedidos` com `"preco":0.01` | Aceita | Preço do banco |
| Erro (JSON inválido) | Stack trace | **400** genérico |
| Muitos logins falhos | Sem limite | (exercício: **429**) |

## 6.11 Reteste

Cada controle precisa de um **teste automatizado**:

```java
@Test void semAutenticacao_devolve401()        { mvc.perform(get("/seguro/pedidos")).andExpect(status().isUnauthorized()); }
@Test void usuarioComum_naoAcessaAdmin()       { /* login maria */ /* GET /seguro/admin/usuarios → 403 */ }
@Test void naoLePedidoDeOutro()                { /* maria → GET /seguro/pedidos/101 → 404 */ }
@Test void respostaNaoTemSenha()               { /* corpo não contém "password" */ }
@Test void excessoDeTentativas_devolve429()    { /* 6ª tentativa de login → 429 */ }
```

## 6.12 Resumo

- Toda requisição passa por: **autenticar → autorizar → validar → limitar → processar → responder o mínimo**.
- **Autorize em cada recurso**: função, **objeto** e **propriedade**.
- **Tokens**: validade curta, assinatura validada, sem segredos no payload, revogação possível.
- Devolva **DTOs mínimos**; nunca a entidade inteira.
- **Rate limiting** contra força bruta e abuso (`429`).
- **Negar por padrão**, CORS restrito, erros genéricos, endpoints de administração fechados, segredos fora do código.

**Próximo:** [7. Laboratório e exercícios](07-laboratorio-e-exercicios.md)
