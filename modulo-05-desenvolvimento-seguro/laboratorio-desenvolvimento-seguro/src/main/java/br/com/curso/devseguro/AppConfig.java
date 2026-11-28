package br.com.curso.devseguro;

import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class AppConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    /** ✅ BCrypt: lento de propósito e com salt aleatório embutido em cada hash. */
    @Bean
    PasswordEncoder passwordEncoder(@Value("${app.bcrypt-cost:12}") int cost) {
        return new BCryptPasswordEncoder(cost);
    }

    /** ✅ 5 falhas em 15 minutos bloqueiam novas tentativas (HTTP 429). */
    @Bean
    RateLimiter rateLimiter(Clock clock) {
        return new RateLimiter(clock, 5, Duration.ofMinutes(15));
    }
}
