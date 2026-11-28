package br.com.curso.devseguro;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

/**
 * Rotas AUXILIARES do laboratório (não fazem parte das APIs testadas): restaurar dados, olhar o banco,
 * demonstrar hash e simular o aplicativo autenticador. Em um sistema real, nada disso existiria.
 */
@RestController
@RequestMapping("/api/lab")
public class LabController {

    private final Seeder seeder;
    private final LabRepository repo;
    private final PasswordEncoder encoder;
    private final TotpService totp;

    public LabController(Seeder seeder, LabRepository repo, PasswordEncoder encoder, TotpService totp) {
        this.seeder = seeder;
        this.repo = repo;
        this.encoder = encoder;
        this.totp = totp;
    }

    @PostMapping("/reset")
    public Map<String, String> reset() {
        seeder.reset();
        return Map.of("mensagem", "Dados restaurados");
    }

    /** O que está de fato gravado no banco: senha em texto puro x hash. */
    @GetMapping("/banco")
    public Map<String, Object> banco() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("users_vuln", repo.listVulnUsers().stream()
                .map(u -> Map.of("id", u.id(), "name", u.name(), "password", u.password())).toList());
        m.put("users_seg", repo.listSecUsers().stream()
                .map(u -> Map.of("id", u.id(), "name", u.name(), "password_hash", u.passwordHash(),
                        "mfa_enabled", u.mfaEnabled())).toList());
        return m;
    }

    /** Demonstração: SHA-256 puro é sempre igual; BCrypt com salt gera hashes diferentes e todos conferem. */
    @GetMapping("/hash")
    public Map<String, Object> hash(@RequestParam String senha) throws Exception {
        String sha = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(senha.getBytes(StandardCharsets.UTF_8)));
        String b1 = encoder.encode(senha), b2 = encoder.encode(senha);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sha256_sem_salt", sha);
        m.put("sha256_de_novo_igual", sha.equals(HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(senha.getBytes(StandardCharsets.UTF_8)))));
        m.put("bcrypt_1", b1);
        m.put("bcrypt_2", b2);
        m.put("bcrypt_hashes_iguais", b1.equals(b2));
        m.put("bcrypt_1_confere", encoder.matches(senha, b1));
        m.put("bcrypt_2_confere", encoder.matches(senha, b2));
        m.put("bcrypt_senha_errada_confere", encoder.matches(senha + "x", b1));
        return m;
    }

    /** Simula o aplicativo autenticador: devolve o código atual de um usuário que tem MFA. */
    @GetMapping("/totp")
    public ResponseEntity<?> totp(@RequestParam(defaultValue = "admin") String usuario) {
        return repo.findSecUserByName(usuario)
                .filter(u -> u.mfaSecret() != null)
                .<ResponseEntity<?>>map(u -> ResponseEntity.ok(Map.of("usuario", u.name(),
                        "codigo", totp.codigoAtual(u.mfaSecret()),
                        "segundosRestantes", TotpService.PASSO_SEGUNDOS - (System.currentTimeMillis() / 1000)
                                % TotpService.PASSO_SEGUNDOS)))
                .orElse(ResponseEntity.status(404).body(Map.of("erro", "Usuário sem segredo de MFA")));
    }
}
