package br.com.curso.devseguro;

import java.math.BigDecimal;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Carrega (e restaura) os dados de teste. As mesmas três contas existem nas duas tabelas:
 * em texto puro na vulnerável e com hash BCrypt na segura.
 * O admin da versão segura já tem MFA ativado, com um segredo FIXO de laboratório.
 */
@Component
public class Seeder implements ApplicationRunner {

    /** Segredo TOTP de laboratório do admin (um app autenticador real também o aceitaria). */
    public static final String SEGREDO_ADMIN = "JBSWY3DPEHPK3PXP";

    private final LabRepository repo;
    private final PasswordEncoder encoder;
    private final RateLimiter limiter;
    private String hashAdmin, hashMaria, hashJoao;

    public Seeder(LabRepository repo, PasswordEncoder encoder, RateLimiter limiter) {
        this.repo = repo;
        this.encoder = encoder;
        this.limiter = limiter;
    }

    @Override
    public void run(ApplicationArguments args) {
        reset();
    }

    public synchronized void reset() {
        if (hashAdmin == null) { // hashes calculados uma vez (BCrypt é lento de propósito)
            hashAdmin = encoder.encode("Adm!n#2024");
            hashMaria = encoder.encode("abc123");
            hashJoao = encoder.encode("senha456");
        }
        repo.limparTudo();

        // ❌ texto puro
        repo.inserirUsuarioVulnComId(1, "admin", "Adm!n#2024", "ADMIN", "admin@lab.local");
        repo.inserirUsuarioVulnComId(2, "maria", "abc123", "USER", "maria@lab.local");
        repo.inserirUsuarioVulnComId(3, "joao", "senha456", "USER", "joao@lab.local");

        // ✅ hash BCrypt
        repo.inserirUsuarioSegComId(1, "admin", hashAdmin, "ADMIN", "admin@lab.local", SEGREDO_ADMIN, true);
        repo.inserirUsuarioSegComId(2, "maria", hashMaria, "USER", "maria@lab.local", null, false);
        repo.inserirUsuarioSegComId(3, "joao", hashJoao, "USER", "joao@lab.local", null, false);

        repo.inserirProduto(1, "Camiseta", new BigDecimal("59.90"));
        repo.inserirProduto(2, "Notebook", new BigDecimal("4500.00"));
        repo.inserirProduto(3, "Mouse", new BigDecimal("80.00"));

        repo.inserirPedidoComId(100, 2, 1, 1, new BigDecimal("59.90"));
        repo.inserirPedidoComId(101, 3, 2, 1, new BigDecimal("4500.00"));
        repo.inserirPedidoComId(102, 3, 3, 1, new BigDecimal("80.00"));

        repo.insertComment("Maria", "Ótimo produto!");
        repo.insertComment("João", "Chegou rápido.");

        limiter.reset();
    }
}
