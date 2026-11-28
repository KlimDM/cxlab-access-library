package ru.cxlab.access.core.policy;

import java.lang.reflect.Method;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

public final class PermissionCoverage {

    private PermissionCoverage() {
    }

    public static boolean isMarked(Method method) {
        Objects.requireNonNull(method, "method");
        return method.isAnnotationPresent(RequiresPermission.class)
                || method.isAnnotationPresent(RequiresAuthentication.class)
                || method.isAnnotationPresent(PublicAccess.class);
    }

    public static List<Method> unmarked(Collection<Method> methods) {
        Objects.requireNonNull(methods, "methods");
        return methods.stream().filter(method -> !isMarked(method)).toList();
    }

    public static void requireMarked(Collection<Method> methods) {
        List<Method> unmarked = unmarked(methods);
        if (!unmarked.isEmpty()) {
            String names = unmarked.stream()
                    .map(method -> method.getDeclaringClass().getSimpleName() + "." + method.getName())
                    .sorted()
                    .collect(Collectors.joining(", "));
            throw new IllegalStateException("methods without access annotation: " + names);
        }
    }
}
