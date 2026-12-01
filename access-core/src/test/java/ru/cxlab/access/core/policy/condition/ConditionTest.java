package ru.cxlab.access.core.policy.condition;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.LocalTime;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import ru.cxlab.access.core.policy.AccessRequest;
import ru.cxlab.access.core.policy.Resource;
import ru.cxlab.access.token.session.Session;

class ConditionTest {

    private final Session session = new Session("s1", "acc1", (a, r, c) -> { }, Clock.systemUTC());

    private AccessRequest request(Map<String, String> subject, Map<String, String> resource,
            Map<String, String> environment) {
        return new AccessRequest(session, subject, new Resource("request", "17", resource), "update",
                environment, false);
    }

    private final AccessRequest authorDraft = request(
            Map.of("id", "acc1", "department", "finance"),
            Map.of("authorId", "acc1", "status", "DRAFT"),
            Map.of("time", "10:30"));

    @Test
    @DisplayName("SubjectEqualsResource — «сотрудник — автор заявки»")
    void subjectEqualsResource() {
        Condition isAuthor = new SubjectEqualsResource("id", "authorId");

        assertTrue(isAuthor.evaluate(authorDraft));
        assertFalse(isAuthor.evaluate(request(Map.of("id", "acc2"), Map.of("authorId", "acc1"), Map.of())));
    }

    @Test
    @DisplayName("AttributeEquals и AttributeIn по атрибутам субъекта, ресурса и среды")
    void equalsAndIn() {
        assertTrue(new AttributeEquals(AttributeSource.RESOURCE, "status", "DRAFT").evaluate(authorDraft));
        assertFalse(new AttributeEquals(AttributeSource.RESOURCE, "status", "APPROVED").evaluate(authorDraft));
        assertTrue(new AttributeIn(AttributeSource.SUBJECT, "department", Set.of("finance", "audit"))
                .evaluate(authorDraft));
        assertFalse(new AttributeIn(AttributeSource.SUBJECT, "department", Set.of("it")).evaluate(authorDraft));
        assertTrue(new AttributeEquals(AttributeSource.ENVIRONMENT, "time", "10:30").evaluate(authorDraft));
    }

    @Test
    @DisplayName("Отсутствующий атрибут — условие не выполнено")
    void missingAttributeIsFalse() {
        AccessRequest empty = request(Map.of(), Map.of(), Map.of());

        assertFalse(new SubjectEqualsResource("id", "authorId").evaluate(empty));
        assertFalse(new AttributeEquals(AttributeSource.RESOURCE, "status", "DRAFT").evaluate(empty));
        assertFalse(new AttributeIn(AttributeSource.SUBJECT, "department", Set.of("finance")).evaluate(empty));
        assertFalse(new TimeWindow(LocalTime.of(9, 0), LocalTime.of(18, 0)).evaluate(empty));
    }

    @Test
    @DisplayName("TimeWindow — рабочее время и окно через полночь; неразборчивое время — false")
    void timeWindow() {
        TimeWindow workingHours = new TimeWindow(LocalTime.of(9, 0), LocalTime.of(18, 0));
        TimeWindow nightShift = new TimeWindow(LocalTime.of(22, 0), LocalTime.of(6, 0));

        assertTrue(workingHours.evaluate(authorDraft));
        assertFalse(workingHours.evaluate(request(Map.of(), Map.of(), Map.of("time", "18:00"))));
        assertTrue(nightShift.evaluate(request(Map.of(), Map.of(), Map.of("time", "23:15"))));
        assertTrue(nightShift.evaluate(request(Map.of(), Map.of(), Map.of("time", "05:59"))));
        assertFalse(nightShift.evaluate(authorDraft));
        assertFalse(workingHours.evaluate(request(Map.of(), Map.of(), Map.of("time", "not-a-time"))));
    }

    @Test
    @DisplayName("Связки AllOf, AnyOf, Not")
    void combinators() {
        Condition isAuthor = new SubjectEqualsResource("id", "authorId");
        Condition isDraft = new AttributeEquals(AttributeSource.RESOURCE, "status", "DRAFT");
        Condition isApproved = new AttributeEquals(AttributeSource.RESOURCE, "status", "APPROVED");

        assertTrue(AllOf.of(isAuthor, isDraft).evaluate(authorDraft));
        assertFalse(AllOf.of(isAuthor, isApproved).evaluate(authorDraft));
        assertTrue(AnyOf.of(isApproved, isDraft).evaluate(authorDraft));
        assertFalse(AnyOf.of(isApproved).evaluate(authorDraft));
        assertTrue(new Not(isApproved).evaluate(authorDraft));
    }

    @Test
    @DisplayName("Некорректные параметры условия отклоняются при создании")
    void invalidParametersRejected() {
        assertThrows(IllegalArgumentException.class, () -> new AllOf(List.of()));
        assertThrows(IllegalArgumentException.class, () -> new AnyOf(List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new AttributeIn(AttributeSource.SUBJECT, "department", Set.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new AttributeEquals(AttributeSource.SUBJECT, "bad name", "x"));
        assertThrows(IllegalArgumentException.class, () -> new SubjectEqualsResource("", "authorId"));
        assertThrows(IllegalArgumentException.class,
                () -> new TimeWindow(LocalTime.of(9, 0), LocalTime.of(9, 0)));
        assertThrows(NullPointerException.class, () -> new Not(null));
        assertThrows(NullPointerException.class, () -> new AttributeEquals(null, "status", "DRAFT"));
    }
}
