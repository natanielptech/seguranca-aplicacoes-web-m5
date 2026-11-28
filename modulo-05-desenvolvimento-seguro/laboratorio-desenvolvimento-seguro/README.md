# laboratorio-desenvolvimento-seguro

Laboratório do Módulo 5: a mesma aplicação com uma API **vulnerável** (`/vulneravel/**`) e uma **segura** (`/seguro/**`), para praticar as defesas do módulo: validação de entrada, parametrização de SQL, output encoding, hash de senhas, MFA (TOTP) e segurança de APIs.

- Java 25 · Spring Boot 4.2 · Spring JDBC · Bean Validation · BCrypt (`spring-security-crypto`) · OWASP HTML Sanitizer · H2 em memória
- ⚠️ Contém código propositalmente inseguro. Rode apenas localmente.

```bash
mvn spring-boot:run   # http://localhost:8080
mvn test              # 39 testes: o mesmo teste acha a falha na vulnerável e é barrado na segura
```

- **Painel:** http://localhost:8080 (uma aba por tópico, com veredito por versão)
- **Banco H2:** http://localhost:8080/h2-console (JDBC URL `jdbc:h2:mem:laboratorio-devseguro`, user `sa`, senha vazia). Compare `USERS_VULN` (texto puro) com `USERS_SEG` (hash BCrypt)

> Se a porta 8080 estiver ocupada (ou se você usa ZAP/Burp nela), suba em outra: `mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080`.

Guia completo: [`../09-laboratorio-java-desenvolvimento-seguro.md`](../09-laboratorio-java-desenvolvimento-seguro.md).
