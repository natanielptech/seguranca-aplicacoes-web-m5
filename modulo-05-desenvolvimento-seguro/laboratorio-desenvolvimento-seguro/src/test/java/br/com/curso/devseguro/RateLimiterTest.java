package br.com.curso.devseguro;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import org.junit.jupiter.api.Test;

class RateLimiterTest {

    /** Relógio que podemos avançar no teste. */
    static class RelogioMutavel extends Clock {
        long agora = 1_000_000L;
        @Override public ZoneId getZone() { return ZoneId.of("UTC"); }
        @Override public Clock withZone(ZoneId z) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(agora); }
    }

    @Test
    void bloqueiaNaQuintaFalhaELiberaDepoisDaJanela() {
        var relogio = new RelogioMutavel();
        var rl = new RateLimiter(relogio, 5, Duration.ofMinutes(15));
        for (int i = 0; i < 4; i++) rl.falha("maria");
        assertFalse(rl.bloqueado("maria"));
        rl.falha("maria");
        assertTrue(rl.bloqueado("maria"));
        assertEquals(900, rl.retryAfterSegundos("maria"));

        relogio.agora += Duration.ofMinutes(15).toMillis();
        assertFalse(rl.bloqueado("maria"));
    }

    @Test
    void chavesSaoIndependentesESucessoZeraOContador() {
        var rl = new RateLimiter(new RelogioMutavel(), 3, Duration.ofMinutes(15));
        rl.falha("a"); rl.falha("a");
        rl.falha("b");
        assertFalse(rl.bloqueado("b"));
        rl.sucesso("a");
        rl.falha("a");
        assertFalse(rl.bloqueado("a"));
    }
}
