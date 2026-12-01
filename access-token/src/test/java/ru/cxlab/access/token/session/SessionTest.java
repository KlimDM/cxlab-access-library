package ru.cxlab.access.token.session;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.token.exception.RoleActivationDeniedException;

class SessionTest {

    private static final Instant START = Instant.parse("2026-11-25T09:00:00Z");

    private final MutableClock clock = new MutableClock(START);
    private final List<String> guardCalls = new ArrayList<>();
    private final RoleActivationGuard allowAll = (accountId, active, candidate) ->
            guardCalls.add(accountId + ":" + active + "+" + candidate);

    @Test
    @DisplayName("Новый сеанс: без активных ролей, время создания = время последней активности")
    void newSession() {
        Session session = new Session("s1", "acc1", allowAll, clock);

        assertEquals(Set.of(), session.activeRoles());
        assertEquals(START, session.createdAt());
        assertEquals(START, session.lastActivity());
    }

    @Test
    @DisplayName("Активация роли проходит через проверку и обновляет время активности")
    void activateRole() {
        Session session = new Session("s1", "acc1", allowAll, clock);
        clock.advance(Duration.ofMinutes(5));

        session.activateRole("Accountant");

        assertEquals(Set.of("Accountant"), session.activeRoles());
        assertEquals(List.of("acc1:[]+Accountant"), guardCalls);
        assertEquals(START.plus(Duration.ofMinutes(5)), session.lastActivity());
    }

    @Test
    @DisplayName("При отказе проверки роль не активируется, состояние сеанса не меняется")
    void deniedActivationLeavesStateUnchanged() {
        RoleActivationGuard denyController = (accountId, active, candidate) -> {
            if (candidate.equals("FinancialController")) {
                throw new RoleActivationDeniedException("SOD_CONFLICT", "denied");
            }
        };
        Session session = new Session("s1", "acc1", denyController, clock);
        session.activateRole("Accountant");

        RoleActivationDeniedException error = assertThrows(RoleActivationDeniedException.class,
                () -> session.activateRole("FinancialController"));

        assertEquals("SOD_CONFLICT", error.reasonCode());
        assertEquals(Set.of("Accountant"), session.activeRoles());
    }

    @Test
    @DisplayName("Исключение в проверке (сбой) тоже не активирует роль — запрет при сбое")
    void guardFailureLeavesStateUnchanged() {
        RoleActivationGuard broken = (accountId, active, candidate) -> {
            throw new IllegalStateException("repository unavailable");
        };
        Session session = new Session("s1", "acc1", broken, clock);

        assertThrows(IllegalStateException.class, () -> session.activateRole("Accountant"));
        assertEquals(Set.of(), session.activeRoles());
    }

    @Test
    @DisplayName("Повторная активация уже активной роли не вызывает проверку повторно")
    void repeatedActivationIsIdempotent() {
        Session session = new Session("s1", "acc1", allowAll, clock);

        session.activateRole("Accountant");
        session.activateRole("Accountant");

        assertEquals(1, guardCalls.size());
        assertEquals(Set.of("Accountant"), session.activeRoles());
    }

    @Test
    @DisplayName("Деактивация убирает роль; проверке передаются текущие активные роли")
    void deactivateRole() {
        Session session = new Session("s1", "acc1", allowAll, clock);
        session.activateRole("Accountant");
        session.activateRole("Employee");

        session.deactivateRole("Accountant");
        session.activateRole("Auditor");

        assertEquals(Set.of("Employee", "Auditor"), session.activeRoles());
        assertEquals("acc1:[Employee]+Auditor", guardCalls.get(guardCalls.size() - 1));
    }

    @Test
    @DisplayName("Множество активных ролей нельзя изменить снаружи; пустые id отклоняются")
    void immutabilityAndValidation() {
        Session session = new Session("s1", "acc1", allowAll, clock);

        assertThrows(UnsupportedOperationException.class, () -> session.activeRoles().add("Admin"));
        assertThrows(IllegalArgumentException.class, () -> new Session(" ", "acc1", allowAll, clock));
        assertThrows(NullPointerException.class, () -> new Session("s1", "acc1", null, clock));
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
