package ru.cxlab.access.core.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.lang.reflect.Method;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class RequiresPermissionTest {

    static class SampleController {

        @RequiresPermission(resource = "request", operation = "approve", idParam = "id")
        public void approve(String id) {
        }

        @RequiresPermission(resource = "request", operation = "create")
        public void create() {
        }

        public void unannotated() {
        }
    }

    @Test
    @DisplayName("Р-5: аннотация доступна во время выполнения — PEP читает ресурс, операцию и параметр пути")
    void annotationIsReadableAtRuntime() throws NoSuchMethodException {
        Method approve = SampleController.class.getMethod("approve", String.class);
        RequiresPermission annotation = approve.getAnnotation(RequiresPermission.class);

        assertEquals("request", annotation.resource());
        assertEquals("approve", annotation.operation());
        assertEquals("id", annotation.idParam());
    }

    @Test
    @DisplayName("Р-5: idParam по умолчанию пуст — операция над типом ресурса (например, «создать»)")
    void idParamDefaultsToEmpty() throws NoSuchMethodException {
        Method create = SampleController.class.getMethod("create");

        assertEquals("", create.getAnnotation(RequiresPermission.class).idParam());
    }

    @Test
    @DisplayName("У метода без аннотации требование не найдено — PEP должен отказать")
    void unannotatedMethodHasNoRequirement() throws NoSuchMethodException {
        Method unannotated = SampleController.class.getMethod("unannotated");

        assertNull(unannotated.getAnnotation(RequiresPermission.class));
    }
}
