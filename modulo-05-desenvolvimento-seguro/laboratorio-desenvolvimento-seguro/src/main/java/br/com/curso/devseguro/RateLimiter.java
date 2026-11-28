package br.com.curso.devseguro;

import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/**
 * Limite de tentativas falhas por chave (janela deslizante). Em memória, para ensino.
 * Em produção com várias instâncias, o contador precisa ser compartilhado (ex.: Redis) ou ficar no gateway.
 */
public class RateLimiter {

    private final Clock clock;
    private final int maxFalhas;
    private final Duration janela;
    private final Map<String, Deque<Long>> falhas = new HashMap<>();

    public RateLimiter(Clock clock, int maxFalhas, Duration janela) {
        this.clock = clock;
        this.maxFalhas = maxFalhas;
        this.janela = janela;
    }

    private void limpar(Deque<Long> q) {
        long limite = clock.millis() - janela.toMillis();
        while (!q.isEmpty() && q.peekFirst() <= limite) q.pollFirst();
    }

    public synchronized boolean bloqueado(String chave) {
        Deque<Long> q = falhas.get(chave);
        if (q == null) return false;
        limpar(q);
        return q.size() >= maxFalhas;
    }

    /** Segundos até a falha mais antiga sair da janela (valor do header Retry-After). */
    public synchronized long retryAfterSegundos(String chave) {
        Deque<Long> q = falhas.get(chave);
        if (q == null || q.isEmpty()) return 0;
        long ate = q.peekFirst() + janela.toMillis();
        return Math.max(1, (ate - clock.millis() + 999) / 1000);
    }

    public synchronized void falha(String chave) {
        falhas.computeIfAbsent(chave, k -> new ArrayDeque<>()).addLast(clock.millis());
    }

    public synchronized void sucesso(String chave) {
        falhas.remove(chave);
    }

    public synchronized void reset() {
        falhas.clear();
    }
}
