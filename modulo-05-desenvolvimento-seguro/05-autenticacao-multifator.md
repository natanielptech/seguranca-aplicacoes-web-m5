# 5. Autenticação multifator (MFA)

## 5.1 O que é MFA?

**MFA** (*Multi-Factor Authentication*) exige **dois ou mais fatores de categorias diferentes** para provar a identidade. Mesmo que a senha vaze, o atacante ainda precisa do **outro fator**.

```text
Senha correta (algo que você SABE)
          +
Código do celular (algo que você TEM)
          ↓
        Acesso
```

> Duas senhas **não** são MFA: são dois fatores da **mesma** categoria.

## 5.2 Fatores de autenticação

| Fator | Categoria | Exemplos | Pontos fracos |
|---|---|---|---|
| **Conhecimento** | Algo que você **sabe** | Senha, PIN, resposta secreta | Vaza, é adivinhada, reutilizada |
| **Posse** | Algo que você **tem** | App autenticador, chave de segurança, SMS no celular | Perda ou roubo do aparelho |
| **Inerência** | Algo que você **é** | Impressão digital, rosto | Não é secreto e não se troca |
| *(Contexto)* | Onde / quando | Localização, dispositivo conhecido | Complemento, não fator isolado |

Por que MFA importa: a maioria dos ataques bem-sucedidos usa **senhas vazadas ou reaproveitadas** (*credential stuffing*) e **phishing**. O segundo fator barra boa parte disso.

## 5.3 Segundo fator: opções

| Método | Segurança | Observações |
|---|---|---|
| **Chaves de segurança / passkeys** (WebAuthn/FIDO2) | ⭐⭐⭐⭐⭐ | Resistem a **phishing**; a credencial é atrelada ao site |
| **Aplicativo autenticador** (TOTP) | ⭐⭐⭐⭐ | Google Authenticator, Microsoft Authenticator, Authy etc.; código muda a cada 30 s |
| **Push no aplicativo** | ⭐⭐⭐ | Cuidado com *MFA fatigue* (usuário aprova por cansaço); prefira *number matching* |
| **SMS / ligação** | ⭐⭐ | Melhor que nada, mas vulnerável a **troca de chip (SIM swap)** e interceptação |
| **E-mail** | ⭐⭐ | Só é tão seguro quanto o e-mail |
| **Códigos de recuperação** | (reserva) | Uso único, guardados offline |

## 5.4 Como funciona o TOTP

**TOTP** (*Time-based One-Time Password*, RFC 6238) é o padrão dos aplicativos autenticadores.

```text
Cadastro (uma vez):
  Servidor gera um SEGREDO aleatório e mostra um QR Code
  Usuário escaneia no app → app e servidor passam a ter o MESMO segredo

A cada login:
  Servidor e app calculam, de forma independente:
     código = HMAC(segredo, tempo atual ÷ 30 s) → 6 dígitos
  Usuário digita o código; o servidor calcula o seu e compara
```

```text
Segredo compartilhado + Relógio  ─►  Código de 6 dígitos (válido ~30 s)
```

Pontos importantes:

- O **segredo** nunca viaja no login, só o código derivado.
- Não depende de rede no celular (cálculo local).
- Os relógios precisam estar **aproximadamente sincronizados**; servidores aceitam uma pequena **janela** (±1 intervalo).
- O código é **de uso único**: não aceitar o mesmo código duas vezes.

### Exemplo de cadastro (`otpauth://`)

O QR Code contém um URI:

```text
otpauth://totp/Laboratorio:maria@exemplo.com?secret=JBSWY3DPEHPK3PXP&issuer=Laboratorio&digits=6&period=30
```

### Cálculo conceitual em Java

```java
// Conceitual: em produção, use uma biblioteca madura (ex.: java-otp, aerogear-otp)
long passo = Instant.now().getEpochSecond() / 30;
byte[] hmac = hmacSha1(segredo, ByteBuffer.allocate(8).putLong(passo).array());
int offset = hmac[hmac.length - 1] & 0x0F;
int bin = ((hmac[offset] & 0x7F) << 24) | ((hmac[offset + 1] & 0xFF) << 16)
        | ((hmac[offset + 2] & 0xFF) << 8) | (hmac[offset + 3] & 0xFF);
String codigo = String.format("%06d", bin % 1_000_000);
```

> **Não implemente criptografia por conta própria em produção.** Use bibliotecas e, de preferência, um provedor de identidade (Keycloak, Auth0, Azure AD...).

## 5.5 Fluxo de login com MFA

```text
1. Usuário envia usuário + senha
        ↓
2. Servidor valida a senha (hash)
        ↓
3. Senha correta? ── não ──► 401
        │ sim
        ▼
4. Servidor cria um estado "PRIMEIRO FATOR OK" (ainda NÃO autenticado por completo)
        ↓
5. Usuário envia o código TOTP
        ↓
6. Servidor valida o código (janela, uso único, limite de tentativas)
        ↓
7. Código correto? ── não ──► 401 (conta tentativa)
        │ sim
        ▼
8. Sessão completa criada (novo ID de sessão)
```

Detalhes que evitam falhas comuns:

- O estado intermediário **não dá acesso** a nenhum recurso; só permite enviar o 2º fator.
- **Limite de tentativas** no código (são só 1.000.000 de combinações): bloquear/atrasar após poucas falhas.
- **Nova sessão** após o MFA (evita fixação, módulo 4).
- O segundo fator **precisa ser verificado no servidor**: nunca confiar em "já fez MFA" vindo do cliente.

## 5.6 Cadastro, recuperação e desligamento: os elos fracos

O MFA é tão forte quanto seu **processo de recuperação**:

| Situação | Prática segura |
|---|---|
| Ativação | Exigir a **senha atual** e **confirmar um código** antes de ativar |
| Perdeu o celular | **Códigos de recuperação** de uso único (gerados na ativação, guardados offline) |
| Desativar MFA | Exigir **reautenticação** (senha + 2º fator) e **avisar** por e-mail |
| Suporte | Verificar identidade com rigor; engenharia social é o ataque preferido contra o suporte |
| Dispositivo confiável | Lembrar por prazo curto, com cookie seguro e revogável |
| Armazenamento do segredo | Guardar o segredo TOTP **criptografado** (precisa ser lido); não é hash |

> Nota: o segredo TOTP precisa ser **recuperado** pelo servidor para calcular o código, por isso aqui usa-se **criptografia**, não hash. Já os **códigos de recuperação** são guardados com **hash**, como senhas.

## 5.7 Ataques contra MFA e defesas

| Ataque | Descrição | Defesa |
|---|---|---|
| **Phishing em tempo real** | Site falso repassa o código no mesmo instante | Passkeys/FIDO2 (atrelados ao domínio) |
| **MFA fatigue** | Disparar dezenas de pushes até o usuário aceitar | *Number matching*, limite de pedidos, alerta |
| **SIM swap** | Atacante transfere o número do celular | Evitar SMS para contas sensíveis |
| **Força bruta no código** | Testar os 10⁶ códigos | Limite de tentativas, atraso progressivo |
| **Reuso de código** | Código interceptado reutilizado | Aceitar cada código **uma vez** |
| **Fluxo contornável** | Pular a etapa do 2º fator ou chamar o endpoint final direto | Verificar o estado de autenticação **no servidor** em cada recurso |
| **Recuperação fraca** | "Esqueci" contorna o MFA | Recuperação com o mesmo rigor |

## 5.8 Quando utilizar MFA

| Situação | Recomendação |
|---|---|
| **Contas administrativas** | **Obrigatório** |
| **Acesso a dados pessoais ou financeiros** | Obrigatório ou fortemente recomendado |
| **E-mail**, gerenciador de senhas, provedores de identidade | **Obrigatório** (são a "chave mestra" das outras contas) |
| **Ações sensíveis** (alterar senha, e-mail, chave de API, transferência) | **Reautenticação** com 2º fator (*step-up*) |
| **Login de usuário comum** | Oferecer **opcional**, incentivar; ou exigir por **risco** (novo dispositivo, local incomum) |
| **Acesso remoto (VPN, painel de nuvem)** | Obrigatório |

Equilíbrio: segurança x atrito. **Autenticação adaptativa** (risco) pede o 2º fator apenas quando o contexto muda.

## 5.9 No laboratório

O laboratório atual não implementa MFA. Duas formas de explorar o conceito:

1. **Demonstração:** cadastrar uma conta de teste em um serviço com app autenticador e observar a mudança de código a cada 30 s.
2. **Atividade (opcional):** adicionar TOTP à versão segura (`/seguro/auth/mfa`) usando uma biblioteca e testar os cenários: código correto, errado, expirado e **reutilizado**.

## 5.10 Resumo

- **MFA** combina fatores de **categorias diferentes**: saber, ter, ser.
- O segundo fator **neutraliza** senha vazada e boa parte dos ataques de credenciais.
- **TOTP:** segredo compartilhado + tempo → código de 6 dígitos a cada 30 s.
- Passkeys/FIDO2 > app autenticador > push > SMS.
- Defenda também: **limite de tentativas**, **uso único**, **recuperação segura**, verificação **no servidor**.
- Exija MFA em contas **administrativas**, **sensíveis** e **ações críticas**.

**Próximo:** [6. Segurança de APIs](06-seguranca-de-apis.md)
