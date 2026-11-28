package br.com.curso.devseguro;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;

public final class Models {
    private Models() {}

    // ---- linhas do banco ----
    /** ❌ senha em texto puro */
    public record VulnUser(long id, String name, String password, String role, String email) {}

    /** ✅ somente o hash */
    public record SecUser(long id, String name, String passwordHash, String role, String email,
                          String mfaSecret, boolean mfaEnabled, long mfaLastStep) {}

    /** DTO de resposta: somente o necessário (sem senha, sem hash, sem segredo de MFA) */
    public record UserView(long id, String name, String role, String email) {}

    public record Product(long id, String nome, BigDecimal preco) {}

    public record Order(long id, long userId, long produtoId, int quantidade, BigDecimal valor) {}

    public record Comment(long id, String autor, String texto) {}

    // ---- ❌ DTOs da versão vulnerável: nenhuma validação ----
    public record LoginVulneravel(String username, String password) {}
    public record CadastroVulneravel(String usuario, String email, String senha) {}
    public record PedidoVulneravel(Long produtoId, Integer quantidade) {}
    /** mass assignment: o cliente pode enviar "role" */
    public record PerfilVulneravel(String email, String role) {}
    public record ComentarioVulneravel(String autor, String texto) {}

    // ---- ✅ DTOs da versão segura: somente os campos permitidos, com Bean Validation ----
    public record LoginSeguro(
            @NotBlank @Size(max = 50) String username,
            @NotBlank @Size(max = 128) String password) {}

    public record CadastroSeguro(
            @NotBlank @Size(min = 3, max = 50) @Pattern(regexp = "^[a-zA-Z0-9_.-]+$") String usuario,
            @NotBlank @Email @Size(max = 120) String email,
            // máximo de 64: o BCrypt só considera os primeiros 72 bytes
            @NotBlank @Size(min = 12, max = 64) String senha) {}

    public record PedidoSeguro(
            @NotNull @Positive Long produtoId,
            @NotNull @Min(1) @Max(10) Integer quantidade) {}

    public record PerfilSeguro(@NotBlank @Email @Size(max = 120) String email) {}

    public record ComentarioSeguro(
            @NotBlank @Size(max = 50) String autor,
            @NotBlank @Size(max = 500) String texto) {}

    public record CodigoMfa(@NotBlank @Pattern(regexp = "^\\d{6}$") String codigo) {}
}
