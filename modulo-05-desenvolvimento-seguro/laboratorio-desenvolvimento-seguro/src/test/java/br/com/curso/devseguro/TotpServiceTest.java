package br.com.curso.devseguro;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class TotpServiceTest {

    // Segredo "12345678901234567890" em Base32 (vetores de teste da RFC 6238, Apêndice B)
    static final String SEGREDO_RFC = TotpService.base32("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

    static TotpService em(long epochSegundos) {
        return new TotpService(Clock.fixed(Instant.ofEpochSecond(epochSegundos), ZoneOffset.UTC));
    }

    @Test
    @DisplayName("Base32 ida e volta")
    void base32() {
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", SEGREDO_RFC);
        assertEquals("12345678901234567890", new String(TotpService.desbase32(SEGREDO_RFC), StandardCharsets.US_ASCII));
    }

    @Test
    @DisplayName("Vetores oficiais da RFC 6238 (6 últimos dígitos do código de 8)")
    void vetoresRfc() {
        assertEquals("287082", em(59).codigoAtual(SEGREDO_RFC));
        assertEquals("081804", em(1111111109L).codigoAtual(SEGREDO_RFC));
        assertEquals("005924", em(1234567890L).codigoAtual(SEGREDO_RFC));
        assertEquals("279037", em(2000000000L).codigoAtual(SEGREDO_RFC));
    }

    @Test
    @DisplayName("Aceita o passo atual e ±1, rejeita passos mais distantes")
    void janela() {
        TotpService t = em(1111111109L);
        long p = t.passoAtual();
        assertTrue(t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p), 0).isPresent());
        assertTrue(t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p - 1), 0).isPresent());
        assertTrue(t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p + 1), 0).isPresent());
        assertTrue(t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p - 2), 0).isEmpty());
        assertTrue(t.verificar(SEGREDO_RFC, "000000".equals(t.codigo(SEGREDO_RFC, p)) ? "111111" : "000000", 0).isEmpty());
    }

    @Test
    @DisplayName("Cada código vale uma única vez (passo já usado é rejeitado)")
    void usoUnico() {
        TotpService t = em(1111111109L);
        long p = t.passoAtual();
        long aceito = t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p), 0).getAsLong();
        assertEquals(p, aceito);
        assertTrue(t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p), aceito).isEmpty());
        assertTrue(t.verificar(SEGREDO_RFC, t.codigo(SEGREDO_RFC, p - 1), aceito).isEmpty());
    }
}
