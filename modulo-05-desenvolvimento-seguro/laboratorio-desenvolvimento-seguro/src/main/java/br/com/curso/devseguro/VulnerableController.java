package br.com.curso.devseguro;

import br.com.curso.devseguro.Models.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.math.BigDecimal;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * ❌ API VULNERÁVEL. Cada método contém propositalmente uma falha dos tópicos 1 a 6 do módulo 5.
 * NUNCA copie este código para um sistema real.
 */
@RestController
@RequestMapping("/vulneravel")
public class VulnerableController {

    private static final String USER = "vuln.usuario";
    private final LabRepository repo;

    public VulnerableController(LabRepository repo) {
        this.repo = repo;
    }

    // ---------- Tópico 4 e 6: senha em texto puro, sem limite de tentativas, sem MFA ----------
    @PostMapping("/auth/login")
    public ResponseEntity<?> login(@RequestBody LoginVulneravel req, HttpServletRequest http) {
        // ❌ compara senha em texto puro; ❌ nenhum limite de tentativas; ❌ nenhum 2º fator
        var user = repo.findVulnUserByName(req.username())
                .filter(u -> u.password().equals(req.password()));
        if (user.isEmpty()) return ResponseEntity.status(401).body(Map.of("erro", "Usuário ou senha inválidos"));
        http.getSession(true).setAttribute(USER, user.get());
        return ResponseEntity.ok(user.get()); // ❌ devolve a entidade inteira, com a SENHA
    }

    @PostMapping("/auth/logout")
    public Map<String, String> logout(HttpSession session) {
        session.invalidate();
        return Map.of("mensagem", "ok");
    }

    @PostMapping("/cadastro")
    public ResponseEntity<?> cadastro(@RequestBody CadastroVulneravel req) {
        // ❌ sem validação, senha "1" aceita; ❌ gravada em TEXTO PURO; ❌ resposta com a senha
        long id = repo.insertVulnUser(req.usuario(), req.senha(), "USER", req.email());
        return ResponseEntity.status(201).body(new VulnUser(id, req.usuario(), req.senha(), "USER", req.email()));
    }

    // ---------- Tópico 2: SQL Injection ----------
    @GetMapping("/produtos")
    public List<Product> produtos(@RequestParam(defaultValue = "") String busca,
                                  @RequestParam(defaultValue = "nome") String ordenar,
                                  @RequestParam(defaultValue = "asc") String direcao) {
        // ❌ valor E estrutura (ORDER BY) concatenados
        String sql = "SELECT id, nome, preco FROM products WHERE nome LIKE '%" + busca + "%' ORDER BY "
                + ordenar + " " + direcao;
        return repo.buscarProdutosPorSql(sql);
    }

    // ---------- Tópico 1: sem validação de entrada ----------
    @PostMapping("/pedidos")
    public ResponseEntity<?> criarPedido(@RequestBody PedidoVulneravel req, HttpSession session) {
        var user = (VulnUser) session.getAttribute(USER);
        if (user == null) return ResponseEntity.status(401).body(Map.of("erro", "Faça login"));
        var produto = repo.findProduct(req.produtoId()); // ❌ null vira NullPointerException (500 com detalhes)
        if (produto.isEmpty()) return ResponseEntity.status(404).body(Map.of("erro", "Produto não encontrado"));
        // ❌ quantidade negativa, zero ou gigante é aceita: o valor do pedido fica negativo
        BigDecimal valor = produto.get().preco().multiply(BigDecimal.valueOf(req.quantidade()));
        long id = repo.insertOrder(user.id(), req.produtoId(), req.quantidade(), valor);
        return ResponseEntity.status(201).body(repo.findOrderById(id).orElseThrow());
    }

    // ---------- Tópico 6: autorização ----------
    @GetMapping("/pedidos/{id}")
    public ResponseEntity<?> pedido(@PathVariable long id, HttpSession session) {
        if (session.getAttribute(USER) == null) return ResponseEntity.status(401).body(Map.of("erro", "Faça login"));
        // ❌ BOLA/IDOR: não verifica se o pedido é do usuário logado
        return repo.findOrderById(id).<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElse(ResponseEntity.status(404).body(Map.of("erro", "Pedido não encontrado")));
    }

    @PutMapping("/perfil")
    public ResponseEntity<?> perfil(@RequestBody PerfilVulneravel req, HttpSession session) {
        var user = (VulnUser) session.getAttribute(USER);
        if (user == null) return ResponseEntity.status(401).body(Map.of("erro", "Faça login"));
        repo.updateVulnProfile(user.id(), req.email(), req.role()); // ❌ BOPLA/mass assignment: aceita "role"
        return ResponseEntity.ok(repo.findVulnUserByName(user.name()).orElseThrow()); // ❌ com a senha
    }

    @GetMapping("/admin/usuarios")
    public List<VulnUser> usuarios() {
        return repo.listVulnUsers(); // ❌ BFLA: nenhuma verificação de perfil (nem de login) e devolve as senhas
    }

    // ---------- Tópico 3: XSS ----------
    @PostMapping("/comentarios")
    public ResponseEntity<?> comentar(@RequestBody ComentarioVulneravel req) {
        repo.insertComment(req.autor(), req.texto()); // ❌ guarda sem limite e sem tratamento
        return ResponseEntity.status(201).body(Map.of("mensagem", "comentário publicado"));
    }

    @GetMapping("/comentarios")
    public List<Comment> comentarios() {
        return repo.listComments();
    }

    @GetMapping(value = "/comentarios.html", produces = MediaType.TEXT_HTML_VALUE + ";charset=UTF-8")
    public String comentariosHtml() {
        StringBuilder sb = new StringBuilder("<!doctype html><html><body><h2>Comentários</h2>");
        for (Comment c : repo.listComments()) {
            // ❌ o dado entra direto no HTML: o navegador interpreta como marcação (Stored XSS)
            sb.append("<p><b>").append(c.autor()).append("</b>: ").append(c.texto()).append("</p>");
        }
        return sb.append("</body></html>").toString();
    }

    // ---------- Erros: ❌ vazam detalhes internos ----------
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> erro(Exception ex) {
        Map<String, Object> corpo = new LinkedHashMap<>();
        corpo.put("erro", ex.getClass().getName() + ": " + ex.getMessage());
        corpo.put("pilha", Arrays.stream(ex.getStackTrace()).limit(6).map(StackTraceElement::toString).toList());
        return ResponseEntity.status(500).body(corpo);
    }
}
