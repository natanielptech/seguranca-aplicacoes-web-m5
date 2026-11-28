package br.com.curso.devseguro;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.OptionalLong;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * TOTP (RFC 6238) escrito do zero SOMENTE para ensino: mostra que o código é
 * HMAC(segredo, tempo/30s) truncado em 6 dígitos. Em produção, use uma biblioteca madura
 * (ou um provedor de identidade) e guarde o segredo CRIPTOGRAFADO.
 */
@Component
public class TotpService {

    static final int PASSO_SEGUNDOS = 30;
    private static final String ALFABETO = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public TotpService(Clock clock) {
        this.clock = clock;
    }

    public long passoAtual() {
        return clock.millis() / 1000 / PASSO_SEGUNDOS;
    }

    /** Segredo aleatório de 160 bits em Base32 (formato lido pelos apps autenticadores). */
    public String gerarSegredo() {
        byte[] b = new byte[20];
        random.nextBytes(b);
        return base32(b);
    }

    public String uri(String emissor, String conta, String segredo) {
        return "otpauth://totp/" + emissor + ":" + conta + "?secret=" + segredo
                + "&issuer=" + emissor + "&digits=6&period=" + PASSO_SEGUNDOS;
    }

    public String codigo(String segredoBase32, long passo) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(desbase32(segredoBase32), "HmacSHA1"));
            byte[] h = mac.doFinal(ByteBuffer.allocate(8).putLong(passo).array());
            int o = h[h.length - 1] & 0x0F;
            int bin = ((h[o] & 0x7F) << 24) | ((h[o + 1] & 0xFF) << 16)
                    | ((h[o + 2] & 0xFF) << 8) | (h[o + 3] & 0xFF);
            return String.format("%06d", bin % 1_000_000);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public String codigoAtual(String segredoBase32) {
        return codigo(segredoBase32, passoAtual());
    }

    /**
     * Aceita o passo atual e ±1 (tolerância de relógio), mas só passos MAIORES que o último já usado:
     * cada código vale uma única vez. Devolve o passo aceito.
     */
    public OptionalLong verificar(String segredoBase32, String informado, long ultimoPassoUsado) {
        long atual = passoAtual();
        for (long p = atual - 1; p <= atual + 1; p++) {
            if (p > ultimoPassoUsado && iguais(codigo(segredoBase32, p), informado)) return OptionalLong.of(p);
        }
        return OptionalLong.empty();
    }

    private static boolean iguais(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    static String base32(byte[] dados) {
        StringBuilder sb = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte b : dados) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(ALFABETO.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) sb.append(ALFABETO.charAt((buffer << (5 - bits)) & 31));
        return sb.toString();
    }

    static byte[] desbase32(String s) {
        ByteBuffer out = ByteBuffer.allocate(s.length() * 5 / 8);
        int buffer = 0, bits = 0;
        for (char c : s.toUpperCase().toCharArray()) {
            int v = ALFABETO.indexOf(c);
            if (v < 0) throw new IllegalArgumentException("Base32 inválido");
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out.put((byte) ((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }
        return out.array();
    }
}
