package br.com.curso.devseguro;

import br.com.curso.devseguro.Models.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import org.owasp.html.HtmlPolicyBuilder;
import org.owasp.html.PolicyFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.util.HtmlUtils;

/** ✅ API SEGURA: as correções dos tópicos 1 a 6 do módulo 5, lado a lado com a vulnerável. */
@RestController
@RequestMapping("/seguro")
public class SecureController {

    private static final Logger log = LoggerFactory.getLogger(SecureController.class);
    private static final String USER = "seg.usuario";       // sessão COMPLETA (senha + MFA, se houver)
    private static final String PRE_AUTH = "seg.preauth";   // só o 1º fator foi aprovado
    private static final Set<String> SENHAS_COMUNS =
            Set.of("123456789012", "senhasenhasenha", "password1234", "qwertyuiop12", "administrador1");
    private static final Set<String> COLUNAS_ORDENAVEIS = Set.of("nome", "preco");

    /** Permite apenas formatação básica; qualquer outra tag/atributo (script, onerror...) é removido. */
    private static final PolicyFactory POLITICA_HTML = new HtmlPolicyBuilder()
            .allowElements("b", "i", "em", "strong", "p", "ul", "ol", "li", "br", "a")
            .allowAttributes("href").onElements("a")
            .allowUrlProtocols("https")
            .requireRelNofollowOnLinks()
            .toFactory();

    private final LabRepository repo;
    private final PasswordEncoder encoder;
    private final TotpService totp;
    private final RateLimiter limiter;
    private final String hashFalso;

    public SecureController(LabRepository repo, PasswordEncoder encoder, TotpService totp, RateLimiter limiter) {
        this.repo = repo;
        this.encoder = encoder;
        this.totp = totp;
        this.limiter = limiter;
        // Hash de uma senha qualquer: quando o usuário NÃO existe, ainda gastamos o mesmo tempo de BCrypt.
        this.hashFalso = encoder.encode("senha-falsa-para-igualar-o-tempo");
    }

    // ---------- Tópicos 4, 5 e 6: BCrypt, rate limiting, MFA ----------
    @PostMapping("/auth/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginSeguro req, HttpServletRequest http) {
        String chave = "login:" + req.username().toLowerCase() + "|" + http.getRemoteAddr();
        if (limiter.bloqueado(chave)) return muitasTentativas(chave);

        Optional<SecUser> user = repo.findSecUserByName(req.username());
        boolean ok = encoder.matches(req.password(), user.map(SecUser::passwordHash).orElse(hashFalso))
                && user.isPresent();
        if (!ok) {
            limiter.falha(chave);
            return ResponseEntity.status(401).body(Map.of("erro", "Usuário ou senha inválidos")); // mesma resposta
        }
        limiter.sucesso(chave);

        HttpSession session = novaSessao(http); // ID novo a cada passo (contra fixação)
        if (user.get().mfaEnabled()) {
            session.setAttribute(PRE_AUTH, user.get().id());
            return ResponseEntity.status(202).body(Map.of("mfa", "necessario",
                    "mensagem", "Informe o código do aplicativo autenticador em /seguro/auth/mfa"));
        }
        return concluirLogin(session, user.get());
    }

    @PostMapping("/auth/mfa")
    public ResponseEntity<?> verificarMfa(@Valid @RequestBody CodigoMfa req, HttpServletRequest http) {
        HttpSession atual = http.getSession(false);
        Object pre = atual == null ? null : atual.getAttribute(PRE_AUTH);
        if (pre == null) return ResponseEntity.status(401).body(Map.of("erro", "Faça o login primeiro"));

        SecUser user = repo.findSecUserById((Long) pre).orElseThrow();
        String chave = "mfa:" + user.id();
        if (limiter.bloqueado(chave)) {
            atual.invalidate();
            return muitasTentativas(chave);
        }
        OptionalLong passo = totp.verificar(user.mfaSecret(), req.codigo(), user.mfaLastStep());
        if (passo.isEmpty()) { // errado, expirado OU já usado
            limiter.falha(chave);
            return ResponseEntity.status(401).body(Map.of("erro", "Código inválido"));
        }
        limiter.sucesso(chave);
        repo.saveMfaLastStep(user.id(), passo.getAsLong()); // cada código vale uma única vez
        return concluirLogin(novaSessao(http), user);
    }

    @PostMapping("/mfa/ativar")
    public ResponseEntity<?> ativarMfa(HttpSession session) {
        UserView u = logado(session);
        if (u == null) return naoAutenticado();
        SecUser user = repo.findSecUserById(u.id()).orElseThrow();
        if (user.mfaEnabled()) return ResponseEntity.status(409).body(Map.of("erro", "MFA já está ativo"));
        String segredo = totp.gerarSegredo();
        repo.saveMfa(user.id(), segredo, false, 0); // só vale depois de CONFIRMAR com um código
        return ResponseEntity.ok(Map.of("segredo", segredo, "otpauth", totp.uri("Laboratorio", user.name(), segredo),
                "proximoPasso", "Cadastre no app e confirme em POST /seguro/mfa/confirmar"));
    }

    @PostMapping("/mfa/confirmar")
    public ResponseEntity<?> confirmarMfa(@Valid @RequestBody CodigoMfa req, HttpSession session) {
        UserView u = logado(session);
        if (u == null) return naoAutenticado();
        SecUser user = repo.findSecUserById(u.id()).orElseThrow();
        if (user.mfaSecret() == null || user.mfaEnabled()) {
            return ResponseEntity.status(409).body(Map.of("erro", "Nada a confirmar"));
        }
        OptionalLong passo = totp.verificar(user.mfaSecret(), req.codigo(), 0);
        if (passo.isEmpty()) return ResponseEntity.status(401).body(Map.of("erro", "Código inválido"));
        repo.saveMfa(user.id(), user.mfaSecret(), true, passo.getAsLong());
        return ResponseEntity.ok(Map.of("mensagem", "MFA ativado"));
    }

    @PostMapping("/auth/logout")
    public Map<String, String> logout(HttpSession session) {
        session.invalidate();
        return Map.of("mensagem", "ok");
    }

    @PostMapping("/cadastro")
    public ResponseEntity<?> cadastro(@Valid @RequestBody CadastroSeguro req) {
        if (SENHAS_COMUNS.contains(req.senha().toLowerCase())) {
            return ResponseEntity.badRequest().body(Map.of("erro", "Senha muito comum, escolha outra"));
        }
        if (repo.findSecUserByName(req.usuario()).isPresent()) {
            return ResponseEntity.status(409).body(Map.of("erro", "Usuário já existe"));
        }
        long id = repo.insertSecUser(req.usuario(), encoder.encode(req.senha()), "USER", req.email()); // só o HASH
        return ResponseEntity.status(201).body(new UserView(id, req.usuario(), "USER", req.email())); // sem senha/hash
    }

    // ---------- Tópico 2: SQL Injection ----------
    @GetMapping("/produtos")
    public List<Product> produtos(@RequestParam(defaultValue = "") @Size(max = 50) String busca,
                                  @RequestParam(defaultValue = "nome") String ordenar,
                                  @RequestParam(defaultValue = "asc") String direcao) {
        // ✅ valor parametrizado (LIKE ?) + estrutura escolhida por ALLOWLIST (o cliente só escolhe uma chave)
        String coluna = COLUNAS_ORDENAVEIS.contains(ordenar) ? ordenar : "nome";
        String dir = "desc".equalsIgnoreCase(direcao) ? "DESC" : "ASC";
        return repo.buscarProdutos(busca, coluna, dir);
    }

    // ---------- Tópico 1: validação de entrada ----------
    @PostMapping("/pedidos")
    public ResponseEntity<?> criarPedido(@Valid @RequestBody PedidoSeguro req, HttpSession session) {
        UserView u = logado(session);
        if (u == null) return naoAutenticado();
        var produto = repo.findProduct(req.produtoId());
        if (produto.isEmpty()) return ResponseEntity.status(404).body(Map.of("erro", "Produto não encontrado"));
        BigDecimal valor = produto.get().preco().multiply(BigDecimal.valueOf(req.quantidade())); // preço do BANCO
        long id = repo.insertOrder(u.id(), req.produtoId(), req.quantidade(), valor);
        return ResponseEntity.status(201).body(repo.findOrderById(id).orElseThrow());
    }

    // ---------- Tópico 6: autorização por objeto, função e propriedade ----------
    @GetMapping("/pedidos/{id}")
    public ResponseEntity<?> pedido(@PathVariable @Positive long id, HttpSession session) {
        UserView u = logado(session);
        if (u == null) return naoAutenticado();
        // ✅ filtra pelo DONO usando a identidade da sessão; 404 também para pedido de outro usuário
        return repo.findOrderByIdAndUser(id, u.id()).<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElse(ResponseEntity.status(404).body(Map.of("erro", "Pedido não encontrado")));
    }

    @PutMapping("/perfil")
    public ResponseEntity<?> perfil(@Valid @RequestBody PerfilSeguro req, HttpSession session) {
        UserView u = logado(session);
        if (u == null) return naoAutenticado();
        repo.updateSecEmail(u.id(), req.email()); // ✅ DTO só tem e-mail: "role" nunca chega aqui
        UserView novo = new UserView(u.id(), u.name(), u.role(), req.email());
        session.setAttribute(USER, novo);
        return ResponseEntity.ok(novo);
    }

    @GetMapping("/admin/usuarios")
    public ResponseEntity<?> usuarios(HttpSession session) {
        UserView u = logado(session);
        if (u == null) return naoAutenticado();
        if (!"ADMIN".equals(u.role())) { // ✅ perfil vem da SESSÃO do servidor
            return ResponseEntity.status(403).body(Map.of("erro", "Acesso negado"));
        }
        return ResponseEntity.ok(repo.listSecUsers().stream()
                .map(s -> new UserView(s.id(), s.name(), s.role(), s.email())).toList()); // sem hash nem segredo
    }

    // ---------- Tópico 3: XSS ----------
    @PostMapping("/comentarios")
    public ResponseEntity<?> comentar(@Valid @RequestBody ComentarioSeguro req) {
        repo.insertComment(req.autor(), req.texto()); // guarda o texto original; a defesa é na SAÍDA
        return ResponseEntity.status(201).body(Map.of("mensagem", "comentário publicado"));
    }

    @GetMapping("/comentarios")
    public List<Comment> comentarios() {
        return repo.listComments();
    }

    /** ✅ Output encoding: &lt; &gt; &amp; &quot; &#39; viram texto. */
    @GetMapping(value = "/comentarios.html", produces = MediaType.TEXT_HTML_VALUE + ";charset=UTF-8")
    public String comentariosHtml() {
        StringBuilder sb = new StringBuilder("<!doctype html><html><body><h2>Comentários</h2>");
        for (Comment c : repo.listComments()) {
            sb.append("<p><b>").append(HtmlUtils.htmlEscape(c.autor())).append("</b>: ")
                    .append(HtmlUtils.htmlEscape(c.texto())).append("</p>");
        }
        return sb.append("</body></html>").toString();
    }

    /** ✅ Quando é PRECISO permitir HTML (negrito, links): sanitizador com allowlist. */
    @GetMapping(value = "/comentarios-ricos.html", produces = MediaType.TEXT_HTML_VALUE + ";charset=UTF-8")
    public String comentariosRicos() {
        StringBuilder sb = new StringBuilder("<!doctype html><html><body><h2>Comentários (HTML permitido)</h2>");
        for (Comment c : repo.listComments()) {
            sb.append("<p><b>").append(HtmlUtils.htmlEscape(c.autor())).append("</b>: ")
                    .append(POLITICA_HTML.sanitize(c.texto())).append("</p>");
        }
        return sb.append("</body></html>").toString();
    }

    // ---------- apoio ----------
    private UserView logado(HttpSession session) {
        return (UserView) session.getAttribute(USER);
    }

    private ResponseEntity<?> naoAutenticado() {
        return ResponseEntity.status(401).body(Map.of("erro", "Autenticação necessária"));
    }

    private ResponseEntity<?> muitasTentativas(String chave) {
        return ResponseEntity.status(429).header("Retry-After", String.valueOf(limiter.retryAfterSegundos(chave)))
                .body(Map.of("erro", "Muitas tentativas. Aguarde e tente novamente"));
    }

    private HttpSession novaSessao(HttpServletRequest http) {
        HttpSession antiga = http.getSession(false);
        if (antiga != null) antiga.invalidate();
        return http.getSession(true);
    }

    private ResponseEntity<?> concluirLogin(HttpSession session, SecUser user) {
        UserView view = new UserView(user.id(), user.name(), user.role(), user.email());
        session.setAttribute(USER, view);
        return ResponseEntity.ok(view); // ✅ sem senha, sem hash, sem segredo de MFA
    }

    // ---------- Erros: ✅ mensagens genéricas, detalhes só no log ----------
    @ExceptionHandler({MethodArgumentNotValidException.class, HandlerMethodValidationException.class,
            HttpMessageNotReadableException.class})
    public ResponseEntity<Map<String, String>> entradaInvalida(Exception ex) {
        return ResponseEntity.badRequest().body(Map.of("erro", "Dados inválidos"));
    }

    @ExceptionHandler(DuplicateKeyException.class)
    public ResponseEntity<Map<String, String>> duplicado() {
        return ResponseEntity.status(409).body(Map.of("erro", "Registro já existe"));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> erro(Exception ex) {
        log.error("Erro inesperado", ex); // detalhes ficam no LOG
        return ResponseEntity.status(500).body(Map.of("erro", "Erro interno"));
    }
}
