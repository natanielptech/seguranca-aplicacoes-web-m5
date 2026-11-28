package br.com.curso.devseguro;

import br.com.curso.devseguro.Models.Comment;
import br.com.curso.devseguro.Models.Order;
import br.com.curso.devseguro.Models.Product;
import br.com.curso.devseguro.Models.SecUser;
import br.com.curso.devseguro.Models.VulnUser;
import java.math.BigDecimal;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

/** Acesso a dados. Tudo é parametrizado, exceto {@link #buscarProdutosPorSql} (usado só pela versão vulnerável). */
@Repository
public class LabRepository {

    private final JdbcClient jdbc;

    public LabRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    // ---------- mapeadores ----------
    private static VulnUser vuln(ResultSet rs, int n) throws SQLException {
        return new VulnUser(rs.getLong("id"), rs.getString("name"), rs.getString("password"),
                rs.getString("role"), rs.getString("email"));
    }

    private static SecUser seg(ResultSet rs, int n) throws SQLException {
        return new SecUser(rs.getLong("id"), rs.getString("name"), rs.getString("password_hash"),
                rs.getString("role"), rs.getString("email"), rs.getString("mfa_secret"),
                rs.getBoolean("mfa_enabled"), rs.getLong("mfa_last_step"));
    }

    private static Product produto(ResultSet rs, int n) throws SQLException {
        return new Product(rs.getLong("id"), rs.getString("nome"), rs.getBigDecimal("preco"));
    }

    private static Order pedido(ResultSet rs, int n) throws SQLException {
        return new Order(rs.getLong("id"), rs.getLong("user_id"), rs.getLong("produto_id"),
                rs.getInt("quantidade"), rs.getBigDecimal("valor"));
    }

    // ---------- usuários da versão vulnerável (senha em texto puro) ----------
    public Optional<VulnUser> findVulnUserByName(String name) {
        return jdbc.sql("SELECT * FROM users_vuln WHERE name = ?").param(name).query(LabRepository::vuln).optional();
    }

    public List<VulnUser> listVulnUsers() {
        return jdbc.sql("SELECT * FROM users_vuln ORDER BY id").query(LabRepository::vuln).list();
    }

    public long insertVulnUser(String name, String password, String role, String email) {
        KeyHolder kh = new GeneratedKeyHolder();
        jdbc.sql("INSERT INTO users_vuln(name, password, role, email) VALUES (?, ?, ?, ?)")
                .params(name, password, role, email).update(kh, "id");
        return kh.getKey().longValue();
    }

    /** role pode ser null (mantém o atual). */
    public void updateVulnProfile(long id, String email, String role) {
        jdbc.sql("UPDATE users_vuln SET email = COALESCE(?, email), role = COALESCE(?, role) WHERE id = ?")
                .params(email, role, id).update();
    }

    // ---------- usuários da versão segura (hash + MFA) ----------
    public Optional<SecUser> findSecUserByName(String name) {
        return jdbc.sql("SELECT * FROM users_seg WHERE name = ?").param(name).query(LabRepository::seg).optional();
    }

    public Optional<SecUser> findSecUserById(long id) {
        return jdbc.sql("SELECT * FROM users_seg WHERE id = ?").param(id).query(LabRepository::seg).optional();
    }

    public List<SecUser> listSecUsers() {
        return jdbc.sql("SELECT * FROM users_seg ORDER BY id").query(LabRepository::seg).list();
    }

    public long insertSecUser(String name, String passwordHash, String role, String email) {
        KeyHolder kh = new GeneratedKeyHolder();
        jdbc.sql("INSERT INTO users_seg(name, password_hash, role, email) VALUES (?, ?, ?, ?)")
                .params(name, passwordHash, role, email).update(kh, "id");
        return kh.getKey().longValue();
    }

    public void updateSecEmail(long id, String email) {
        jdbc.sql("UPDATE users_seg SET email = ? WHERE id = ?").params(email, id).update();
    }

    public void saveMfa(long id, String secret, boolean enabled, long lastStep) {
        jdbc.sql("UPDATE users_seg SET mfa_secret = ?, mfa_enabled = ?, mfa_last_step = ? WHERE id = ?")
                .params(secret, enabled, lastStep, id).update();
    }

    public void saveMfaLastStep(long id, long lastStep) {
        jdbc.sql("UPDATE users_seg SET mfa_last_step = ? WHERE id = ?").params(lastStep, id).update();
    }

    // ---------- produtos ----------
    public Optional<Product> findProduct(long id) {
        return jdbc.sql("SELECT * FROM products WHERE id = ?").param(id).query(LabRepository::produto).optional();
    }

    /** ✅ Valor parametrizado; coluna e direção chegam já validadas por allowlist. */
    public List<Product> buscarProdutos(String busca, String colunaPermitida, String direcaoPermitida) {
        return jdbc.sql("SELECT id, nome, preco FROM products WHERE LOWER(nome) LIKE ? ORDER BY "
                        + colunaPermitida + " " + direcaoPermitida)
                .param("%" + busca.toLowerCase() + "%").query(LabRepository::produto).list();
    }

    /** ❌ Usado SOMENTE pela versão vulnerável, com SQL montado por concatenação. */
    public List<Product> buscarProdutosPorSql(String sql) {
        return jdbc.sql(sql).query(LabRepository::produto).list();
    }

    // ---------- pedidos ----------
    public long insertOrder(long userId, long produtoId, int quantidade, BigDecimal valor) {
        KeyHolder kh = new GeneratedKeyHolder();
        jdbc.sql("INSERT INTO orders(user_id, produto_id, quantidade, valor) VALUES (?, ?, ?, ?)")
                .params(userId, produtoId, quantidade, valor).update(kh, "id");
        return kh.getKey().longValue();
    }

    public Optional<Order> findOrderById(long id) {
        return jdbc.sql("SELECT * FROM orders WHERE id = ?").param(id).query(LabRepository::pedido).optional();
    }

    public Optional<Order> findOrderByIdAndUser(long id, long userId) {
        return jdbc.sql("SELECT * FROM orders WHERE id = ? AND user_id = ?")
                .params(id, userId).query(LabRepository::pedido).optional();
    }

    public List<Order> listOrdersByUser(long userId) {
        return jdbc.sql("SELECT * FROM orders WHERE user_id = ? ORDER BY id")
                .param(userId).query(LabRepository::pedido).list();
    }

    // ---------- comentários ----------
    public void insertComment(String autor, String texto) {
        jdbc.sql("INSERT INTO comments(autor, texto) VALUES (?, ?)").params(autor, texto).update();
    }

    public List<Comment> listComments() {
        return jdbc.sql("SELECT * FROM comments ORDER BY id")
                .query((rs, n) -> new Comment(rs.getLong("id"), rs.getString("autor"), rs.getString("texto"))).list();
    }

    // ---------- reset ----------
    void limparTudo() {
        jdbc.sql("DELETE FROM orders").update();
        jdbc.sql("DELETE FROM comments").update();
        jdbc.sql("DELETE FROM users_vuln").update();
        jdbc.sql("DELETE FROM users_seg").update();
        jdbc.sql("DELETE FROM products").update();
    }

    void inserirUsuarioVulnComId(long id, String name, String password, String role, String email) {
        jdbc.sql("INSERT INTO users_vuln(id, name, password, role, email) VALUES (?, ?, ?, ?, ?)")
                .params(id, name, password, role, email).update();
    }

    void inserirUsuarioSegComId(long id, String name, String hash, String role, String email,
                                String mfaSecret, boolean mfaEnabled) {
        jdbc.sql("INSERT INTO users_seg(id, name, password_hash, role, email, mfa_secret, mfa_enabled) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?)")
                .params(id, name, hash, role, email, mfaSecret, mfaEnabled).update();
    }

    void inserirProduto(long id, String nome, BigDecimal preco) {
        jdbc.sql("INSERT INTO products(id, nome, preco) VALUES (?, ?, ?)").params(id, nome, preco).update();
    }

    void inserirPedidoComId(long id, long userId, long produtoId, int qtd, BigDecimal valor) {
        jdbc.sql("INSERT INTO orders(id, user_id, produto_id, quantidade, valor) VALUES (?, ?, ?, ?, ?)")
                .params(id, userId, produtoId, qtd, valor).update();
    }
}
