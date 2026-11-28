package br.com.curso.devseguro;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Cada teste prova uma defesa do módulo 5: o MESMO teste encontra a falha na versão vulnerável
 * e é barrado na versão segura.
 */
@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:teste-devseguro;DB_CLOSE_DELAY=-1",
        "app.bcrypt-cost=4"})
@AutoConfigureMockMvc
class DesenvolvimentoSeguroTest {

    @Autowired MockMvc mvc;
    @Autowired Seeder seeder;
    @Autowired LabRepository repo;
    @Autowired TotpService totp;
    @Autowired PasswordEncoder encoder;

    @BeforeEach
    void restaurar() {
        seeder.reset();
    }

    // ---------- auxiliares ----------
    ResultActions json(MockHttpServletRequestBuilder req, MockHttpSession s, String corpo) throws Exception {
        if (s != null) req.session(s);
        return mvc.perform(corpo == null ? req : req.contentType(MediaType.APPLICATION_JSON).content(corpo));
    }

    MockHttpSession login(String versao, String usuario, String senha) throws Exception {
        var res = mvc.perform(post("/" + versao + "/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + usuario + "\",\"password\":\"" + senha + "\"}"))
                .andExpect(status().isOk()).andReturn();
        return (MockHttpSession) res.getRequest().getSession(false);
    }

    String corpoLoginErrado(String usuario) {
        return "{\"username\":\"" + usuario + "\",\"password\":\"errada\"}";
    }

    // =====================================================================================
    @Nested @DisplayName("❌ Versão VULNERÁVEL: cada teste encontra uma falha")
    class Vulneravel {

        @Test @DisplayName("1. Validação: quantidade negativa gera pedido de valor negativo")
        void quantidadeNegativa() throws Exception {
            var s = login("vulneravel", "maria", "abc123");
            json(post("/vulneravel/pedidos"), s, "{\"produtoId\":3,\"quantidade\":-5}")
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.valor").value(-400.0));
        }

        @Test @DisplayName("1. Validação: tipo errado e corpo ausente devolvem 500 com detalhes internos")
        void erroVazaDetalhes() throws Exception {
            var s = login("vulneravel", "maria", "abc123");
            json(post("/vulneravel/pedidos"), s, "{\"produtoId\":3,\"quantidade\":\"abc\"}")
                    .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.pilha").isArray());
            json(post("/vulneravel/pedidos"), s, "{\"quantidade\":1}")
                    .andExpect(status().isInternalServerError())
                    .andExpect(content().string(containsString("NullPointerException")));
        }

        @Test @DisplayName("2. SQL Injection (UNION) lista usuário e senha de outra tabela")
        void sqlInjectionUnion() throws Exception {
            mvc.perform(get("/vulneravel/produtos")
                            .param("busca", "zzz' UNION SELECT id, name || ':' || password, 0 FROM users_vuln --"))
                    .andExpect(status().isOk())
                    .andExpect(content().string(containsString("admin:Adm!n#2024")))
                    .andExpect(content().string(containsString("maria:abc123")));
        }

        @Test @DisplayName("2. SQL Injection: aspa simples e ORDER BY inválido vazam o erro do banco")
        void errosDeSql() throws Exception {
            mvc.perform(get("/vulneravel/produtos").param("busca", "'"))
                    .andExpect(status().isInternalServerError())
                    .andExpect(content().string(containsString("SQL")));
            mvc.perform(get("/vulneravel/produtos").param("ordenar", "coluna_inexistente"))
                    .andExpect(status().isInternalServerError());
        }

        @Test @DisplayName("3. Stored XSS: o HTML do comentário é devolvido sem codificação")
        void storedXss() throws Exception {
            json(post("/vulneravel/comentarios"), null, "{\"autor\":\"x\",\"texto\":\"<img src=x onerror=alert(1)>\"}")
                    .andExpect(status().isCreated());
            mvc.perform(get("/vulneravel/comentarios.html"))
                    .andExpect(status().isOk())
                    .andExpect(content().string(containsString("<img src=x onerror=alert(1)>")))
                    .andExpect(header().doesNotExist("Content-Security-Policy"));
        }

        @Test @DisplayName("4. Senhas ficam em texto puro e voltam na resposta do login")
        void senhaEmTextoPuro() throws Exception {
            assertEquals("abc123", repo.findVulnUserByName("maria").orElseThrow().password());
            mvc.perform(post("/vulneravel/auth/login").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"maria\",\"password\":\"abc123\"}"))
                    .andExpect(jsonPath("$.password").value("abc123"));
        }

        @Test @DisplayName("4. Cadastro aceita senha fraca e grava em texto puro")
        void cadastroFraco() throws Exception {
            json(post("/vulneravel/cadastro"), null, "{\"usuario\":\"novo\",\"email\":\"x\",\"senha\":\"1\"}")
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.password").value("1"));
            assertEquals("1", repo.findVulnUserByName("novo").orElseThrow().password());
        }

        @Test @DisplayName("5/6. Sem limite de tentativas e sem MFA: 20 erros seguidos e o admin entra só com a senha")
        void semLimiteESemMfa() throws Exception {
            for (int i = 0; i < 20; i++) {
                json(post("/vulneravel/auth/login"), null, corpoLoginErrado("admin")).andExpect(status().isUnauthorized());
            }
            json(post("/vulneravel/auth/login"), null, "{\"username\":\"admin\",\"password\":\"Adm!n#2024\"}")
                    .andExpect(status().isOk());
        }

        @Test @DisplayName("6. BOLA: maria lê o pedido do joao")
        void bola() throws Exception {
            json(get("/vulneravel/pedidos/101"), login("vulneravel", "maria", "abc123"), null)
                    .andExpect(status().isOk()).andExpect(jsonPath("$.userId").value(3));
        }

        @Test @DisplayName("6. BFLA: lista de usuários (com senhas) aberta até sem login")
        void bfla() throws Exception {
            mvc.perform(get("/vulneravel/admin/usuarios")).andExpect(status().isOk())
                    .andExpect(content().string(containsString("Adm!n#2024")));
        }

        @Test @DisplayName("6. BOPLA: maria se promove a ADMIN enviando \"role\"")
        void massAssignment() throws Exception {
            json(put("/vulneravel/perfil"), login("vulneravel", "maria", "abc123"),
                    "{\"email\":\"m@x.com\",\"role\":\"ADMIN\"}").andExpect(jsonPath("$.role").value("ADMIN"));
        }
    }

    // =====================================================================================
    @Nested @DisplayName("✅ Versão SEGURA: o mesmo teste é barrado")
    class Segura {

        @Test @DisplayName("1. Validação: -5, 0, 11, texto, nulo e JSON inválido dão 400 sem detalhes")
        void validacao() throws Exception {
            var s = login("seguro", "maria", "abc123");
            for (String corpo : new String[]{
                    "{\"produtoId\":3,\"quantidade\":-5}", "{\"produtoId\":3,\"quantidade\":0}",
                    "{\"produtoId\":3,\"quantidade\":11}", "{\"produtoId\":3,\"quantidade\":\"abc\"}",
                    "{\"quantidade\":1}", "{isto nao e json"}) {
                json(post("/seguro/pedidos"), s, corpo).andExpect(status().isBadRequest())
                        .andExpect(jsonPath("$.erro").value("Dados inválidos"))
                        .andExpect(content().string(not(containsString("Exception"))));
            }
            json(post("/seguro/pedidos"), s, "{\"produtoId\":3,\"quantidade\":2}")
                    .andExpect(status().isCreated()).andExpect(jsonPath("$.valor").value(160.0));
        }

        @Test @DisplayName("2. SQL Injection: carga curta vira só texto de busca; a longa é barrada pela validação")
        void sqlInjection() throws Exception {
            for (String carga : new String[]{"'", "' OR '1'='1", "x' OR 1=1 --"}) {
                mvc.perform(get("/seguro/produtos").param("busca", carga))
                        .andExpect(status().isOk()).andExpect(content().json("[]"));
            }
            String uniao = "zzz' UNION SELECT id, name || ':' || password_hash, 0 FROM users_seg --";
            mvc.perform(get("/seguro/produtos").param("busca", uniao)).andExpect(status().isBadRequest());
        }

        @Test @DisplayName("2. A parametrização sozinha (sem a validação de tamanho) já neutraliza o UNION")
        void parametrizacaoSozinha() {
            String uniao = "zzz' UNION SELECT id, name || ':' || password_hash, 0 FROM users_seg --";
            assertTrue(repo.buscarProdutos(uniao, "nome", "ASC").isEmpty());
        }

        @Test @DisplayName("2. ORDER BY por allowlist: valor desconhecido cai no padrão; busca normal funciona")
        void allowlist() throws Exception {
            mvc.perform(get("/seguro/produtos").param("ordenar", "coluna_inexistente; DROP TABLE products"))
                    .andExpect(status().isOk()).andExpect(jsonPath("$[0].nome").value("Camiseta"));
            mvc.perform(get("/seguro/produtos").param("ordenar", "preco").param("direcao", "desc"))
                    .andExpect(jsonPath("$[0].nome").value("Notebook"));
            mvc.perform(get("/seguro/produtos").param("busca", "mouse"))
                    .andExpect(jsonPath("$[0].nome").value("Mouse")).andExpect(jsonPath("$.length()").value(1));
        }

        @Test @DisplayName("2. Busca com mais de 50 caracteres é rejeitada (400)")
        void buscaLonga() throws Exception {
            mvc.perform(get("/seguro/produtos").param("busca", "a".repeat(51))).andExpect(status().isBadRequest());
        }

        @Test @DisplayName("3. XSS: o HTML do comentário é codificado e há CSP")
        void xssCodificado() throws Exception {
            json(post("/seguro/comentarios"), null, "{\"autor\":\"x\",\"texto\":\"<img src=x onerror=alert(1)>\"}")
                    .andExpect(status().isCreated());
            mvc.perform(get("/seguro/comentarios.html"))
                    .andExpect(content().string(not(containsString("<img"))))
                    .andExpect(content().string(containsString("&lt;img src=x onerror=alert(1)&gt;")))
                    .andExpect(header().string("Content-Security-Policy", containsString("script-src 'none'")))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"));
        }

        @Test @DisplayName("3. Sanitizador: mantém <b>, remove <script>, onerror e javascript:")
        void sanitizador() throws Exception {
            json(post("/seguro/comentarios"), null,
                    "{\"autor\":\"x\",\"texto\":\"<b>ok</b><script>alert(1)</script><img src=x onerror=alert(1)>"
                            + "<a href=\\\"javascript:alert(1)\\\">link</a>\"}").andExpect(status().isCreated());
            mvc.perform(get("/seguro/comentarios-ricos.html"))
                    .andExpect(content().string(containsString("<b>ok</b>")))
                    .andExpect(content().string(not(containsString("<script"))))
                    .andExpect(content().string(not(containsString("onerror"))))
                    .andExpect(content().string(not(containsString("javascript:"))));
        }

        @Test @DisplayName("4. Senhas: só hash BCrypt, salt diferente por usuário, nada devolvido na resposta")
        void senhasComHash() throws Exception {
            var a = repo.findSecUserByName("maria").orElseThrow().passwordHash();
            assertTrue(a.startsWith("$2"));
            assertNotEquals("abc123", a);
            assertTrue(encoder.matches("abc123", a));
            // duas contas com a MESMA senha geram hashes DIFERENTES (salt)
            for (String nome : new String[]{"ana", "bia"}) {
                json(post("/seguro/cadastro"), null,
                        "{\"usuario\":\"" + nome + "\",\"email\":\"" + nome + "@x.com\",\"senha\":\"SenhaForte#2026\"}")
                        .andExpect(status().isCreated()).andExpect(jsonPath("$.password").doesNotExist())
                        .andExpect(jsonPath("$.passwordHash").doesNotExist());
            }
            assertNotEquals(repo.findSecUserByName("ana").orElseThrow().passwordHash(),
                    repo.findSecUserByName("bia").orElseThrow().passwordHash());
            mvc.perform(post("/seguro/auth/login").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"ana\",\"password\":\"SenhaForte#2026\"}"))
                    .andExpect(status().isOk()).andExpect(content().string(not(containsString("$2"))))
                    .andExpect(content().string(not(containsString("SenhaForte"))));
        }

        @Test @DisplayName("4. Política de senha: curta, comum, usuário inválido ou duplicado são rejeitados")
        void politicaDeSenha() throws Exception {
            String ok = "{\"usuario\":\"%s\",\"email\":\"a@x.com\",\"senha\":\"%s\"}";
            json(post("/seguro/cadastro"), null, ok.formatted("novo", "1")).andExpect(status().isBadRequest());
            json(post("/seguro/cadastro"), null, ok.formatted("novo", "password1234")).andExpect(status().isBadRequest());
            json(post("/seguro/cadastro"), null, ok.formatted("no vo; --", "SenhaForte#2026")).andExpect(status().isBadRequest());
            json(post("/seguro/cadastro"), null, ok.formatted("maria", "SenhaForte#2026")).andExpect(status().isConflict());
        }

        @Test @DisplayName("4. Login: mesma resposta para usuário inexistente e senha errada")
        void semEnumeracao() throws Exception {
            String a = json(post("/seguro/auth/login"), null, corpoLoginErrado("maria"))
                    .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
            String b = json(post("/seguro/auth/login"), null, corpoLoginErrado("fantasma"))
                    .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
            assertEquals(a, b);
        }

        @Test @DisplayName("5. MFA: senha correta não basta; sem o código não há acesso")
        void mfaExigido() throws Exception {
            var res = json(post("/seguro/auth/login"), null, "{\"username\":\"admin\",\"password\":\"Adm!n#2024\"}")
                    .andExpect(status().isAccepted()).andExpect(jsonPath("$.mfa").value("necessario")).andReturn();
            var s = (MockHttpSession) res.getRequest().getSession(false);
            // com o 1º fator aprovado, ainda NÃO há acesso aos recursos
            json(get("/seguro/admin/usuarios"), s, null).andExpect(status().isUnauthorized());
            // código errado
            json(post("/seguro/auth/mfa"), s, "{\"codigo\":\"000000\"}").andExpect(status().isUnauthorized());
            // código certo
            String codigo = totp.codigoAtual(Seeder.SEGREDO_ADMIN);
            var res2 = json(post("/seguro/auth/mfa"), s, "{\"codigo\":\"" + codigo + "\"}")
                    .andExpect(status().isOk()).andExpect(jsonPath("$.name").value("admin")).andReturn();
            var s2 = (MockHttpSession) res2.getRequest().getSession(false);
            assertNotEquals(s.getId(), s2.getId(), "a sessão deve ser renovada após o MFA");
            json(get("/seguro/admin/usuarios"), s2, null).andExpect(status().isOk());
        }

        @Test @DisplayName("5. MFA: o código é de uso único (reuso é recusado)")
        void mfaUsoUnico() throws Exception {
            String codigo = totp.codigoAtual(Seeder.SEGREDO_ADMIN);
            for (int tentativa = 0; tentativa < 2; tentativa++) {
                var res = json(post("/seguro/auth/login"), null, "{\"username\":\"admin\",\"password\":\"Adm!n#2024\"}")
                        .andExpect(status().isAccepted()).andReturn();
                var s = (MockHttpSession) res.getRequest().getSession(false);
                var r = json(post("/seguro/auth/mfa"), s, "{\"codigo\":\"" + codigo + "\"}");
                r.andExpect(status().is(tentativa == 0 ? 200 : 401));
            }
        }

        @Test @DisplayName("5. MFA: a 6ª tentativa de código errado leva a 429")
        void mfaForcaBruta() throws Exception {
            var res = json(post("/seguro/auth/login"), null, "{\"username\":\"admin\",\"password\":\"Adm!n#2024\"}")
                    .andExpect(status().isAccepted()).andReturn();
            var s = (MockHttpSession) res.getRequest().getSession(false);
            String certo = totp.codigoAtual(Seeder.SEGREDO_ADMIN);
            String errado = certo.equals("123456") ? "654321" : "123456";
            for (int i = 0; i < 5; i++) json(post("/seguro/auth/mfa"), s, "{\"codigo\":\"" + errado + "\"}")
                    .andExpect(status().isUnauthorized());
            json(post("/seguro/auth/mfa"), s, "{\"codigo\":\"" + certo + "\"}")
                    .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));
        }

        @Test @DisplayName("5. MFA: ativação só vale depois de confirmar com um código")
        void ativarMfa() throws Exception {
            var s = login("seguro", "maria", "abc123");
            String segredo = json(post("/seguro/mfa/ativar"), s, null).andExpect(status().isOk())
                    .andExpect(jsonPath("$.otpauth").value(containsString("otpauth://totp/")))
                    .andReturn().getResponse().getContentAsString().replaceAll(".*\"segredo\":\"([A-Z2-7]+)\".*", "$1");
            assertFalse(repo.findSecUserByName("maria").orElseThrow().mfaEnabled());
            json(post("/seguro/mfa/confirmar"), s, "{\"codigo\":\"000000\"}").andExpect(status().isUnauthorized());
            json(post("/seguro/mfa/confirmar"), s, "{\"codigo\":\"" + totp.codigoAtual(segredo) + "\"}")
                    .andExpect(status().isOk());
            assertTrue(repo.findSecUserByName("maria").orElseThrow().mfaEnabled());
            // a partir daqui, o login da maria exige o 2º fator
            json(post("/seguro/auth/login"), null, "{\"username\":\"maria\",\"password\":\"abc123\"}")
                    .andExpect(status().isAccepted());
        }

        @Test @DisplayName("6. Rate limiting: 6ª tentativa errada devolve 429, até com a senha certa")
        void rateLimiting() throws Exception {
            for (int i = 0; i < 5; i++) json(post("/seguro/auth/login"), null, corpoLoginErrado("maria"))
                    .andExpect(status().isUnauthorized());
            json(post("/seguro/auth/login"), null, corpoLoginErrado("maria"))
                    .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));
            json(post("/seguro/auth/login"), null, "{\"username\":\"maria\",\"password\":\"abc123\"}")
                    .andExpect(status().isTooManyRequests());
            // outra conta não é afetada
            json(post("/seguro/auth/login"), null, "{\"username\":\"joao\",\"password\":\"senha456\"}")
                    .andExpect(status().isOk());
        }

        @Test @DisplayName("6. BOLA: pedido de outro usuário vira 404; o próprio funciona")
        void bola() throws Exception {
            var s = login("seguro", "maria", "abc123");
            json(get("/seguro/pedidos/101"), s, null).andExpect(status().isNotFound());
            json(get("/seguro/pedidos/100"), s, null).andExpect(status().isOk());
        }

        @Test @DisplayName("6. BFLA: sem login 401; usuário comum 403; resposta do admin sem hash")
        void bfla() throws Exception {
            mvc.perform(get("/seguro/admin/usuarios")).andExpect(status().isUnauthorized());
            json(get("/seguro/admin/usuarios"), login("seguro", "maria", "abc123"), null)
                    .andExpect(status().isForbidden());
        }

        @Test @DisplayName("6. BOPLA: o campo \"role\" é ignorado e a resposta nunca traz hash")
        void massAssignment() throws Exception {
            var s = login("seguro", "maria", "abc123");
            json(put("/seguro/perfil"), s, "{\"email\":\"m@x.com\",\"role\":\"ADMIN\"}")
                    .andExpect(jsonPath("$.role").value("USER")).andExpect(jsonPath("$.email").value("m@x.com"));
            assertEquals("USER", repo.findSecUserByName("maria").orElseThrow().role());
            json(get("/seguro/admin/usuarios"), s, null).andExpect(status().isForbidden());
        }

        @Test @DisplayName("6. Admin (após MFA) vê usuários sem hash nem segredo de MFA")
        void adminSemDadosSensiveis() throws Exception {
            var res = json(post("/seguro/auth/login"), null, "{\"username\":\"admin\",\"password\":\"Adm!n#2024\"}")
                    .andReturn();
            var s = (MockHttpSession) res.getRequest().getSession(false);
            var res2 = json(post("/seguro/auth/mfa"), s,
                    "{\"codigo\":\"" + totp.codigoAtual(Seeder.SEGREDO_ADMIN) + "\"}").andExpect(status().isOk()).andReturn();
            json(get("/seguro/admin/usuarios"), (MockHttpSession) res2.getRequest().getSession(false), null)
                    .andExpect(status().isOk())
                    .andExpect(content().string(not(containsString("$2"))))
                    .andExpect(content().string(not(containsString("mfa"))))
                    .andExpect(content().string(not(containsString("JBSWY3DP"))));
        }

        @Test @DisplayName("Logout invalida a sessão")
        void logout() throws Exception {
            var s = login("seguro", "maria", "abc123");
            json(post("/seguro/auth/logout"), s, null).andExpect(status().isOk());
            json(get("/seguro/pedidos/100"), s, null).andExpect(status().isUnauthorized());
        }
    }

    // =====================================================================================
    @Test @DisplayName("Lab: /api/lab/banco mostra texto puro x hash; /api/lab/hash mostra o efeito do salt")
    void rotasDoLab() throws Exception {
        mvc.perform(get("/api/lab/banco"))
                .andExpect(jsonPath("$.users_vuln[1].password").value("abc123"))
                .andExpect(jsonPath("$.users_seg[1].password_hash").value(containsString("$2")));
        mvc.perform(get("/api/lab/hash").param("senha", "abc123"))
                .andExpect(jsonPath("$.sha256_sem_salt")
                        .value("6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090"))
                .andExpect(jsonPath("$.bcrypt_hashes_iguais").value(false))
                .andExpect(jsonPath("$.bcrypt_1_confere").value(true))
                .andExpect(jsonPath("$.bcrypt_2_confere").value(true))
                .andExpect(jsonPath("$.bcrypt_senha_errada_confere").value(false));
        mvc.perform(get("/api/lab/totp")).andExpect(jsonPath("$.codigo").value(totp.codigoAtual(Seeder.SEGREDO_ADMIN)));
        mvc.perform(get("/api/lab/totp").param("usuario", "maria")).andExpect(status().isNotFound());
    }

    @Test @DisplayName("Cabeçalhos: vulnerável vaza Server e não tem CSP; segura tem CSP e não vaza")
    void cabecalhos() throws Exception {
        mvc.perform(get("/vulneravel/produtos")).andExpect(header().exists("Server"))
                .andExpect(header().doesNotExist("Content-Security-Policy"));
        mvc.perform(get("/seguro/produtos")).andExpect(header().exists("Content-Security-Policy"))
                .andExpect(header().doesNotExist("Server"));
    }
}
