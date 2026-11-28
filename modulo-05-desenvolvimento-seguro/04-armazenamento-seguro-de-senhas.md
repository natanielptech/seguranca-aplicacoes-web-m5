# 4. Armazenamento seguro de senhas

> Nos laboratórios, as senhas ficam em **texto puro** no banco **apenas para facilitar o ensino**. Em um sistema real isso é uma falha grave. Este tópico mostra o jeito certo.

## 4.1 Por que não armazenar senhas em texto puro?

Se o banco vazar (por SQL Injection, backup exposto, funcionário mal-intencionado, erro de configuração), o atacante recebe **todas as senhas utilizáveis**.

Consequências:

- acesso às contas dos usuários **neste** sistema;
- **reutilização de senha**: muitas pessoas usam a mesma senha em e-mail, banco e redes sociais, e o atacante tenta em outros serviços (*credential stuffing*);
- dano à reputação e **responsabilização legal** (LGPD).

Lembre-se do teste D do módulo 4: a resposta do login vulnerável **devolvia a senha**. Com senhas em texto puro, uma única falha de leitura entrega tudo.

> Regra: **nem a própria aplicação deve conseguir recuperar a senha original.** Se ela consegue "enviar sua senha por e-mail", está armazenada de forma insegura.

## 4.2 Hash

Uma **função de hash** transforma uma entrada em uma saída de tamanho fixo, em **uma só direção**:

```text
"abc123"  ──SHA-256──►  6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090
                     (só para ilustrar; não existe operação inversa)
```

Propriedades:

- **determinística:** mesma entrada, mesma saída;
- **unidirecional:** não há como "desfazer" (só tentar adivinhar);
- **efeito avalanche:** mudar 1 caractere muda tudo.

### Hash x criptografia

| | Hash | Criptografia |
|---|---|---|
| Direção | **Uma via** | **Duas vias** (cifrar e decifrar) |
| Chave | Não usa | Usa chave |
| Recuperar o original? | **Não** | **Sim**, com a chave |
| Uso para senhas | ✅ Sim | ❌ Não (quem tem a chave lê todas) |
| Uso típico | Senhas, integridade de arquivos | Dados que precisam ser lidos depois (cartão, documentos) |

## 4.3 Hash simples não basta

### Ataque 1: tabelas pré-calculadas (*rainbow tables*)

Se `hash("abc123")` é sempre o mesmo valor, o atacante já tem uma tabela de bilhões de senhas comuns e seus hashes e **consulta** o hash vazado.

### Ataque 2: força bruta com hardware rápido

Algoritmos como **MD5**, **SHA-1** e **SHA-256 puro** foram feitos para serem **rápidos**. Uma placa de vídeo testa **bilhões** de combinações por segundo. Rapidez é o contrário do que se quer para senhas.

```text
❌ MD5(senha)        ❌ SHA-1(senha)        ❌ SHA-256(senha)       (rápidos, sem salt)
```

## 4.4 Salt

**Salt** é um valor **aleatório e único por usuário**, gerado no cadastro e **misturado à senha** antes do hash:

```text
Senha + Salt aleatório ──hash──► Hash armazenado (junto com o salt)
```

| Usuário | Senha | Salt | Hash armazenado |
|---|---|---|---|
| ana | `abc123` | `x9Kp...` | `f3a1...` |
| bia | `abc123` | `Qw7z...` | `8d02...` |

Mesmo com **a mesma senha**, os hashes **são diferentes**. O salt:

- **invalida** as tabelas pré-calculadas;
- impede perceber que dois usuários têm a mesma senha;
- **não é segredo**: pode ficar junto do hash. Seu papel é a **unicidade**, não o sigilo.

## 4.5 Algoritmos apropriados para senhas

São **lentos e configuráveis de propósito**, e já incluem o salt:

| Algoritmo | Observações |
|---|---|
| **Argon2id** | Vencedor da *Password Hashing Competition*; consome **memória** e tempo, dificultando hardware especializado. Recomendação atual da OWASP |
| **scrypt** | Também exige memória |
| **BCrypt** | Muito difundido e maduro; fator de custo ajustável. Limite de **72 bytes** de senha |
| **PBKDF2** | Padronizado e aprovado por normas; precisa de muitas iterações |

Recomendações atuais (OWASP *Password Storage Cheat Sheet*): **Argon2id** como primeira escolha; BCrypt é aceitável com custo adequado. **Consulte a referência** para os parâmetros vigentes, pois mudam com o tempo.

Nunca invente o seu algoritmo e nunca use MD5/SHA puro para senha.

## 4.6 Fluxos

**Cadastro / troca de senha**

```text
Senha informada
      ↓
Gerar salt aleatório
      ↓
Hash lento (Argon2id / BCrypt) com salt
      ↓
Armazenar apenas o hash (que já contém salt e parâmetros)
```

**Login**

```text
Usuário + senha informada
        ↓
Buscar o hash armazenado do usuário
        ↓
Recalcular o hash da senha informada (mesmo salt e parâmetros)
        ↓
Comparar com o hash armazenado
        ↓
Autenticado  ou  rejeitado
```

O banco guarda algo como (BCrypt, valor ilustrativo):

```text
$2a$12$KIXQ1bZ0y3Wm8c1u5Zr7yeC0v3m5tP8yH7s2n6aQd1fLq9XJt4kGa
 │  │  └─ salt (22 caracteres) + hash
 │  └─ custo (2^12 rodadas)
 └─ versão do algoritmo
```

## 4.7 Spring Security Crypto

Dependência (não exige o Spring Security completo):

```xml
<dependency>
  <groupId>org.springframework.security</groupId>
  <artifactId>spring-security-crypto</artifactId>
</dependency>
```

```java
// BCrypt
PasswordEncoder encoder = new BCryptPasswordEncoder(12);   // custo 12

String hash = encoder.encode("abc123");                     // salt gerado automaticamente
boolean ok = encoder.matches("abc123", hash);               // true
boolean erro = encoder.matches("errada", hash);             // false
```

```java
// Argon2id (requer a biblioteca Bouncy Castle no classpath)
PasswordEncoder argon = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
```

```java
// Recomendado: delega para vários algoritmos e permite migrar no futuro
PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
// armazena como: {bcrypt}$2a$10$...
```

> O `DelegatingPasswordEncoder` guarda um prefixo (`{bcrypt}`), o que facilita **trocar de algoritmo** no futuro sem invalidar usuários existentes.

### No laboratório (aplicado à versão segura)

```java
// cadastro
String hash = encoder.encode(request.senha());
jdbc.sql("INSERT INTO users(name, password, role) VALUES (?, ?, 'USER')")
    .params(request.usuario(), hash).update();

// login
Optional<User> user = repo.findUserByName(username);
String hashParaComparar = user.map(User::password).orElse(HASH_FALSO);   // evita diferença de tempo
boolean ok = encoder.matches(password, hashParaComparar) && user.isPresent();
if (!ok) return ResponseEntity.status(401).body(Map.of("erro", "Usuário ou senha inválidos"));
```

`HASH_FALSO` é um hash válido de uma senha qualquer, calculado na inicialização: quando o usuário **não existe**, a aplicação ainda gasta o mesmo tempo, evitando **enumeração por tempo de resposta** (módulo 4).

## 4.8 Outras boas práticas

| Prática | Por quê |
|---|---|
| **Política de senha**: mínimo de 12 caracteres, permitir frases longas e espaços | Comprimento pesa mais que "regras de símbolos" |
| **Bloquear senhas comuns/vazadas** (listas como *Have I Been Pwned*) | `123456` e `senha` não resistem a nenhum hash |
| **Não forçar troca periódica** sem motivo (suspeita de vazamento) | Trocas forçadas geram senhas fracas e previsíveis |
| **Limitar tentativas** (*rate limiting*, bloqueio progressivo) | Impede adivinhação online |
| **Mensagem única** de erro de login | Evita enumeração (módulo 4) |
| **HTTPS** sempre | A senha trafega no login |
| **Nunca registrar** senha em log | Logs vazam |
| **Reavaliar o custo** periodicamente e **rehash no login** | Hardware melhora com o tempo |
| **Recuperação por link com token de uso único e expiração** | Nunca enviar a senha |
| Considerar **pepper** (segredo fora do banco) | Camada extra; exige gestão de chave |

### Atualização transparente do hash

```java
if (encoder.matches(senha, hashSalvo) && encoder.upgradeEncoding(hashSalvo)) {
    repo.atualizarHash(userId, encoder.encode(senha));    // migra para o custo/algoritmo atual
}
```

## 4.9 Migrando um sistema com senhas em texto puro

1. Adicione a coluna `password_hash`.
2. **Gere o hash de todas** as senhas existentes (script de migração) e **apague** o texto puro.
3. Faça o login usar `matches`.
4. Se algum dia o texto puro vazou, **force a redefinição** das senhas e comunique.

Se o sistema guardava **MD5/SHA sem salt**, faça o *rehash* no próximo login (`upgradeEncoding`) e/ou **envolva** o hash antigo no novo (`bcrypt(md5(senha))`) para proteger toda a base de imediato.

## 4.10 Reteste

| Verificação | Antes | Depois |
|---|---|---|
| `SELECT password FROM users` no H2 console | `abc123` legível | `{bcrypt}$2a$...` ilegível |
| Duas contas com a mesma senha | Valores iguais | Valores **diferentes** (salt) |
| Resposta do login | Devolve a senha | **Nunca** devolve senha nem hash |
| Tempo de verificação | Instantâneo | ~100 ms (custo intencional) |

```java
@Test
void senhaNaoPodeSerGravadaEmTextoPuro() {
    service.cadastrar("nova", "SenhaForte#2026");
    String gravada = repo.findUserByName("nova").orElseThrow().password();
    assertNotEquals("SenhaForte#2026", gravada);
    assertTrue(encoder.matches("SenhaForte#2026", gravada));
}
```

## 4.11 Resumo

- Nunca guarde senha em **texto puro**; guarde só o **hash**.
- **Hash** é de uma via; **criptografia** é de duas vias: para senha, use **hash**.
- **Salt** aleatório por usuário derrota tabelas pré-calculadas.
- Use algoritmo **lento e próprio para senhas**: **Argon2id** ou **BCrypt** (nunca MD5/SHA puro).
- No Spring: `PasswordEncoder` (`matches`, `encode`), de preferência `DelegatingPasswordEncoder`.
- Complemente com **limite de tentativas**, **mensagem única**, **HTTPS** e **MFA** (próximo tópico).

**Próximo:** [5. Autenticação multifator](05-autenticacao-multifator.md)
