# 3. Proteção contra XSS

> No módulo 3 você viu o navegador executando um script que **veio de um dado**. Aqui estão as defesas, na ordem em que devem ser pensadas.

## 3.1 Recordando o problema

```text
Entrada do usuário → Aplicação → HTML → Navegador executa como CÓDIGO
```

O XSS acontece quando a aplicação insere dado não confiável **no HTML** sem tratá-lo, e o navegador interpreta esse dado como marcação ou script.

## 3.2 A regra central: codificar na saída

> **Proteção principal contra XSS = *output encoding* (codificação de saída) adequada ao contexto.**

Codificar significa transformar caracteres especiais em uma forma que o navegador exibe como **texto**:

```text
<script>alert(1)</script>
        ↓ encoding de HTML
&lt;script&gt;alert(1)&lt;/script&gt;     → aparece na tela como texto, não executa
```

| Caractere | Entidade HTML |
|---|---|
| `<` | `&lt;` |
| `>` | `&gt;` |
| `&` | `&amp;` |
| `"` | `&quot;` |
| `'` | `&#x27;` |

## 3.3 Validação, sanitização, encoding e escaping

| Técnica | Quando usar | Observação |
|---|---|---|
| **Validação** | Na entrada: aceitar só o formato esperado | Reduz risco, **não basta** |
| **Sanitização** | Quando é preciso permitir HTML (editor de texto rico) | Remove tags/atributos perigosos com **biblioteca** (OWASP Java HTML Sanitizer) |
| **Encoding** | Na saída: transformar o dado em texto seguro | **Defesa principal** |
| **Escaping** | Sinônimo prático de encoding (escape de caracteres especiais) | Depende do **contexto** |
| **Tratamento seguro de conteúdo** | Preferir APIs que tratam como texto (`textContent`) | Evita o problema na origem |

## 3.4 O contexto define a codificação

O mesmo dado precisa de codificação **diferente** conforme **onde** é inserido:

| Contexto | Exemplo | Defesa |
|---|---|---|
| **Corpo HTML** | `<p>${dado}</p>` | Encoding de HTML |
| **Atributo HTML** | `<input value="${dado}">` | Encoding de atributo + **sempre aspas** |
| **JavaScript** | `<script>var x = '${dado}'</script>` | Evitar. Se necessário, encoding de JS; melhor passar dado como `data-*` ou JSON seguro |
| **URL** | `<a href="${dado}">` | Validar o **esquema** (`https:`/`http:`, nunca `javascript:`) + encoding de URL |
| **CSS** | `style="color:${dado}"` | Evitar; allowlist de valores |

> Encoding de HTML **não** protege dado colocado dentro de `<script>` ou de `href="javascript:..."`.

## 3.5 Frameworks que codificam por padrão

### Thymeleaf

```html
<!-- ✅ th:text codifica automaticamente -->
<p th:text="${comentario.texto}"></p>

<!-- ❌ th:utext NÃO codifica: só com conteúdo já sanitizado -->
<p th:utext="${comentario.texto}"></p>
```

### JavaScript no navegador

```javascript
// ✅ trata como texto
elemento.textContent = comentario;

// ❌ interpreta como HTML
elemento.innerHTML = comentario;
```

APIs perigosas (*sinks*) a evitar com dado não confiável: `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `eval`, `setTimeout("string")`, atributos `on*`, `location = dado`.

### Se for gerar HTML manualmente em Java

```java
// OWASP Java Encoder (org.owasp.encoder:encoder)
String seguro = Encode.forHtml(dado);
String paraAtributo = Encode.forHtmlAttribute(dado);
String paraJs = Encode.forJavaScript(dado);
String paraUrl = Encode.forUriComponent(dado);
```

## 3.6 Quando é preciso permitir HTML: sanitização

Editores de texto rico (negrito, links, listas) precisam aceitar **algum** HTML. Nunca escreva regex para "limpar": use uma biblioteca com **allowlist** de tags e atributos.

```java
// OWASP Java HTML Sanitizer (com.googlecode.owasp-java-html-sanitizer)
PolicyFactory politica = new HtmlPolicyBuilder()
    .allowElements("b", "i", "em", "strong", "p", "ul", "ol", "li", "br")
    .allowElements("a").allowAttributes("href").onElements("a")
    .allowUrlProtocols("https")            // bloqueia javascript:
    .requireRelNofollowOnLinks()
    .toFactory();

String limpo = politica.sanitize(entradaDoUsuario);
```

Resultado:

```text
Entrada:  <b>oi</b><script>alert(1)</script><img src=x onerror=alert(1)>
Saída:    <b>oi</b>              (script e img removidos)
```

Boas práticas:

- **Sanitize na saída** (ou ao salvar, mas sempre com a mesma política) e **não** edite o resultado depois.
- Mantenha a biblioteca **atualizada** (novas técnicas de bypass surgem).
- Se não precisa de HTML, **não permita**: use encoding.

## 3.7 Defesas complementares (camadas)

### Content-Security-Policy (CSP)

Cabeçalho que diz ao navegador **de onde** scripts podem vir, reduzindo muito o impacto de um XSS que escape:

```http
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
```

- Sem `'unsafe-inline'`: scripts inline injetados **não executam**.
- Para scripts inline legítimos, use **nonce** por requisição.

Em Spring (com Spring Security):

```java
http.headers(h -> h.contentSecurityPolicy(csp ->
    csp.policyDirectives("default-src 'self'; script-src 'self'; object-src 'none'")));
```

### Cookies

- **`HttpOnly`**: impede que um script **leia** o cookie de sessão (não impede o XSS de agir em nome do usuário).
- **`Secure`** e **`SameSite`**: ver módulo 4.

### Outros

- `X-Content-Type-Options: nosniff`.
- **Trusted Types** (navegadores modernos) para travar *sinks* do DOM.
- Revisão de bibliotecas de terceiros (XSS em dependências).

## 3.8 Reteste

| Teste | Antes | Depois |
|---|---|---|
| Comentário com `<b>teste</b>` | Aparece em **negrito** (HTML interpretado) | Aparece o **texto** `<b>teste</b>` |
| `<img src=x onerror=...>` (inofensivo) | Dispara o evento | Aparece como texto |
| `href="javascript:..."` | Link executável | Esquema rejeitado |
| Resposta sem CSP | Nenhuma restrição | CSP presente; script inline bloqueado |

Teste automatizado:

```java
@Test
void comentarioNaoPodeInjetarHtml() throws Exception {
    mvc.perform(post("/seguro/comentarios")
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"texto\":\"<b>oi</b>\"}"))
       .andExpect(status().isCreated());

    mvc.perform(get("/seguro/comentarios"))
       .andExpect(content().string(not(containsString("<b>oi</b>"))));   // deve estar codificado
}
```

## 3.9 Resumo

- XSS = dado interpretado como **código** pelo navegador.
- **Defesa principal:** *output encoding* conforme o **contexto**.
- Use `th:text`, `textContent`; evite `th:utext`, `innerHTML`, `document.write`.
- Para HTML permitido: **sanitização com biblioteca** e allowlist.
- Camadas: **CSP**, `HttpOnly`, `nosniff`, Trusted Types.
- Validação ajuda, mas **não** é a defesa principal.

**Próximo:** [4. Armazenamento seguro de senhas](04-armazenamento-seguro-de-senhas.md)
