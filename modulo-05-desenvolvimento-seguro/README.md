# Módulo 5 — Desenvolvimento Seguro

**Carga horária:** 2 horas
**Pré-requisito:** Módulos 1 a 4 (HTTP, SQL Injection, XSS, controle de acesso e testes de segurança)

> **Aviso:** os exemplos de código vulneráveis existem apenas para mostrar o que **não** fazer. Execute qualquer teste **somente** no laboratório do curso ou em ambientes próprios.

---

## O que você vai aprender

Nos módulos 2, 3 e 4 você **encontrou** falhas. Agora você assume o outro lado: o de quem **constrói**. Ao final deste módulo você será capaz de:

- explicar por que e como **validar entradas** no servidor, e por que isso nunca é a única camada de proteção;
- **prevenir SQL Injection** com consultas parametrizadas e separar dados de comandos;
- **prevenir XSS** com output encoding conforme o contexto, sanitização, CSP e `HttpOnly`;
- **armazenar senhas** com hash, salt e algoritmos próprios para senhas (BCrypt, Argon2), e explicar a diferença entre hash e criptografia;
- explicar como funciona a **autenticação multifator (MFA)** e como funcionam os códigos temporários (TOTP);
- proteger **APIs**: autenticação, autorização, validação, exposição excessiva de dados, rate limiting e tokens.

## Como estudar

```text
CONCEITO → EXEMPLO → DEMONSTRAÇÃO → ANÁLISE DO CÓDIGO → CORREÇÃO → RETESTE → LABORATÓRIO
```

Em cada tópico aparece o **código vulnerável**, o **código protegido** e o **teste que prova a diferença**.

## Roteiro (2 horas)

| # | Arquivo | Conteúdo | Tempo |
|---|---|---|---:|
| 1 | [01-validacao-de-entrada.md](01-validacao-de-entrada.md) | Por que validar, cliente x servidor, lista de permissão, Bean Validation | 20 min |
| 2 | [02-protecao-contra-sql-injection.md](02-protecao-contra-sql-injection.md) | Prepared statements, parametrização, o que não é parametrizável | 15 min |
| 3 | [03-protecao-contra-xss.md](03-protecao-contra-xss.md) | Validação, sanitização, encoding, escaping, CSP | 15 min |
| 4 | [04-armazenamento-seguro-de-senhas.md](04-armazenamento-seguro-de-senhas.md) | Hash, salt, BCrypt/Argon2, hash x criptografia, fluxo de login | 20 min |
| 5 | [05-autenticacao-multifator.md](05-autenticacao-multifator.md) | Fatores, TOTP, apps autenticadores, recuperação, quando exigir | 15 min |
| 6 | [06-seguranca-de-apis.md](06-seguranca-de-apis.md) | Autenticação, autorização, exposição de dados, rate limiting, tokens | 25 min |
| 7 | [07-laboratorio-e-exercicios.md](07-laboratorio-e-exercicios.md) | Laboratório guiado, exercícios, gabarito | 5 min + prática |
| 8 | [08-resumo-e-glossario.md](08-resumo-e-glossario.md) | Resumo, checklist do desenvolvedor, glossário, referências | 5 min |
| 9 | [09-laboratorio-java-desenvolvimento-seguro.md](09-laboratorio-java-desenvolvimento-seguro.md) | Projeto Java/Spring Boot: API vulnerável x segura, painel e testes ([código](laboratorio-desenvolvimento-seguro)) | extra |

## Mapa do módulo

```text
                    NUNCA CONFIE NO CLIENTE
                             │
     ┌──────────────┬────────┴───────┬───────────────┐
     ▼              ▼                ▼               ▼
  ENTRADA        SAÍDA          IDENTIDADE         API
 validar,      encoding,      senha com hash,    autenticar,
 parametrizar  CSP, sanitizar     MFA            autorizar, limitar
     │              │                │               │
     └──────────────┴───────┬────────┴───────────────┘
                            ▼
                  DEFESA EM CAMADAS
```

## A ideia que conecta tudo

```text
Nenhuma defesa isolada é suficiente.
Cada camada assume que a anterior pode falhar.
```

- Validou a entrada? **Ainda** parametrize a consulta.
- Parametrizou? **Ainda** limite os privilégios do usuário do banco.
- Codificou a saída? **Ainda** configure CSP e `HttpOnly`.
- Guardou a senha com hash? **Ainda** limite tentativas e ofereça MFA.
- Autenticou a API? **Ainda** verifique a autorização **em cada recurso**.

## Conexão com o laboratório

Os projetos Spring Boot dos módulos anteriores (`laboratorio-sqli`, `laboratorio-xss` e `laboratorio-testes`) já trazem as versões **vulnerável** e **segura** lado a lado. Este módulo tem o seu próprio projeto, [`laboratorio-desenvolvimento-seguro`](laboratorio-desenvolvimento-seguro) (guia no arquivo 9), que reúne as defesas de **validação, SQL, XSS, senhas com BCrypt, MFA (TOTP) e API**, com painel e testes automatizados.
