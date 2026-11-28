# 2. Proteção contra SQL Injection

> No módulo 2 você explorou o SQL Injection. Aqui você vai ver **por que a correção funciona** e como aplicá-la em qualquer situação.

## 2.1 Recordando o problema

```java
// ❌ VULNERÁVEL: o dado do usuário vira PARTE do comando
String sql = "SELECT * FROM users WHERE name = '" + name + "'";
```

Com `name = ' OR '1'='1' --`, o banco recebe:

```sql
SELECT * FROM users WHERE name = '' OR '1'='1' --'
```

A causa raiz é **misturar dados e comando** no mesmo texto: o banco não sabe onde termina o comando e começa o dado.

## 2.2 A solução: separar dados de comandos

Com **consulta parametrizada**, o SQL é enviado **com marcadores** (`?`) e os valores vão **separados**:

```text
1. A aplicação envia o MOLDE:    SELECT * FROM users WHERE name = ?
2. O banco compila o molde (a estrutura fica FIXA)
3. A aplicação envia o VALOR:    ' OR '1'='1' --
4. O banco trata o valor SOMENTE como dado
```

O valor malicioso vira apenas um **nome de usuário muito estranho** que não existe. Nada é executado como comando.

```text
Antes:  texto do usuário  ──►  [ vira SQL ]       ──►  executa
Depois: texto do usuário  ──►  [ é só parâmetro ] ──►  procura um nome igual a esse texto
```

## 2.3 `PreparedStatement` (JDBC puro)

```java
String sql = "SELECT id, name, role FROM users WHERE name = ? AND password = ?";

try (PreparedStatement stmt = connection.prepareStatement(sql)) {
    stmt.setString(1, name);       // parâmetro 1
    stmt.setString(2, password);   // parâmetro 2
    try (ResultSet rs = stmt.executeQuery()) {
        // ...
    }
}
```

> `Statement` + concatenação **nunca** para dados do usuário. Use sempre `PreparedStatement`.

## 2.4 Spring: `JdbcClient` e `JdbcTemplate`

```java
// JdbcClient (Spring 6.1+): parâmetros posicionais
jdbc.sql("SELECT id, name, role FROM users WHERE name = ?")
    .param(name)
    .query(User.class)
    .optional();

// JdbcClient: parâmetros nomeados
jdbc.sql("SELECT * FROM orders WHERE id = :id AND user_id = :userId")
    .param("id", id)
    .param("userId", userId)
    .query(Order.class)
    .optional();

// JdbcTemplate
jdbcTemplate.queryForObject(
    "SELECT COUNT(*) FROM users WHERE name = ?", Integer.class, name);
```

É o que as versões `/seguro/**` dos laboratórios fazem.

## 2.5 JPA / Spring Data

```java
// ✅ métodos derivados: parametrizados automaticamente
Optional<User> findByName(String name);

// ✅ JPQL com parâmetro nomeado
@Query("SELECT u FROM User u WHERE u.name = :name")
Optional<User> buscar(@Param("name") String name);

// ✅ SQL nativo também aceita parâmetro
@Query(value = "SELECT * FROM users WHERE name = :name", nativeQuery = true)
Optional<User> buscarNativo(@Param("name") String name);
```

```java
// ❌ EntityManager com concatenação: também vulnerável
em.createQuery("SELECT u FROM User u WHERE u.name = '" + name + "'");

// ✅
em.createQuery("SELECT u FROM User u WHERE u.name = :name", User.class)
  .setParameter("name", name);
```

> Usar **ORM não vacina** contra SQL Injection. O problema é a **concatenação**, em qualquer camada.

## 2.6 O que **não** se parametriza

Marcadores `?` valem para **valores**, não para **estrutura**: nome de tabela, nome de coluna, direção de ordenação (`ASC`/`DESC`).

```java
// ❌ vulnerável
"SELECT * FROM produtos ORDER BY " + coluna + " " + direcao

// ✅ allowlist: o cliente escolhe uma CHAVE, o servidor decide o SQL
Map<String, String> COLUNAS = Map.of("nome", "nome", "preco", "preco");
String coluna = COLUNAS.getOrDefault(param, "nome");           // padrão seguro
String direcao = "desc".equalsIgnoreCase(dir) ? "DESC" : "ASC";
String sql = "SELECT * FROM produtos ORDER BY " + coluna + " " + direcao;
```

Também é preciso tomar cuidado com o `LIKE`: parametrize o valor **inteiro** (`"%" + termo + "%"` é passado como parâmetro, não concatenado no SQL):

```java
jdbc.sql("SELECT * FROM produtos WHERE nome LIKE ?")
    .param("%" + termo + "%")      // ✅ o % faz parte do VALOR
    .query(Produto.class).list();
```

E para `IN (...)` com lista variável, gere **um marcador por item**, ou use parâmetro nomeado com coleção (`:ids`) no `NamedParameterJdbcTemplate`.

## 2.7 Defesa em camadas no banco

Parametrizar é a defesa principal. Camadas adicionais **limitam o estrago** se algo escapar:

| Camada | Prática |
|---|---|
| **Privilégio mínimo** | O usuário do banco da aplicação **não** é `sa`/`root`/DBA. Só `SELECT`/`INSERT`/`UPDATE` nas tabelas necessárias; sem `DROP`, sem acesso a outros esquemas |
| **Contas separadas** | Contas diferentes para leitura, escrita e migração |
| **Erros genéricos** | Nunca devolver mensagem do banco ao cliente (módulo 4, teste D) |
| **Validação de entrada** | Tipo, tamanho e formato (tópico 1) |
| **Senhas com hash** | Mesmo que haja vazamento, o dano é menor (tópico 4) |
| **WAF / monitoramento** | Detectar sondagens; **não** substitui a correção no código |
| **Logs** | Registrar consultas anômalas e falhas repetidas |

## 2.8 Reteste: provar que a correção funciona

Repita o **mesmo** teste que encontrou a falha:

| Teste | Antes (vulnerável) | Depois (seguro) |
|---|---|---|
| `username = '` | `500` + erro de SQL no corpo | `401` genérico |
| `username = ' OR '1'='1' --` | `200`, login sem senha | `401` |
| `username = admin' --` | `200` como admin | `401` |

Automatize como **teste de regressão**, para que a falha não volte:

```java
@Test
void loginNaoPodeSerBurladoPorSqlInjection() throws Exception {
    mvc.perform(post("/seguro/auth/login")
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"username\":\"' OR '1'='1' --\",\"password\":\"x\"}"))
       .andExpect(status().isUnauthorized());
}
```

## 2.9 Revisão de código: o que procurar

- Concatenação (`+`, `String.format`, `concat`, `StringBuilder`) montando SQL com variáveis.
- `Statement` em vez de `PreparedStatement`.
- `nativeQuery = true` com concatenação.
- `ORDER BY`, nome de tabela ou coluna vindo do cliente.
- Mensagens de exceção do banco devolvidas na resposta.
- Usuário do banco com privilégios de administrador.

> Ferramentas de **análise estática (SAST)** ajudam a achar concatenação de SQL, mas a revisão humana continua necessária.

## 2.10 Resumo

- A causa é **misturar dados e comando**; a cura é **separá-los**.
- Use **`PreparedStatement`**, **`JdbcClient`**/`JdbcTemplate` com `?` ou `:nome`, **JPA** com parâmetros.
- **Estrutura** (tabela, coluna, ordenação) não é parametrizável: use **allowlist**.
- ORM **não** protege contra concatenação.
- Adicione **privilégio mínimo**, **erros genéricos** e **logs**.
- Prove com **reteste** e **teste automatizado**.

**Próximo:** [3. Proteção contra XSS](03-protecao-contra-xss.md)
