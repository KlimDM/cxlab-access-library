package ru.cxlab.access.core.data;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.UnaryOperator;
import ru.cxlab.access.core.audit.AuditEventType;
import ru.cxlab.access.core.audit.AuditLog;
import ru.cxlab.access.core.audit.AuditRecord;
import ru.cxlab.access.crypto.exception.CryptoException;
import ru.cxlab.access.crypto.envelope.EncryptedField;
import ru.cxlab.access.crypto.envelope.EnvelopeEncryption;
import ru.cxlab.access.crypto.exception.IntegrityException;
import ru.cxlab.access.crypto.exception.UnknownKeyVersionException;
import ru.cxlab.access.core.validation.Validation;

public final class ProtectedFields {


    private final EnvelopeEncryption envelope;
    private final AuditLog auditLog;
    private final Clock clock;

    public ProtectedFields(EnvelopeEncryption envelope, AuditLog auditLog, Clock clock) {
        this.envelope = Objects.requireNonNull(envelope, "envelope");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public String encrypt(String resourceType, String resourceId, String field, String value) {
        Objects.requireNonNull(value, "value");
        byte[] plaintext = value.getBytes(StandardCharsets.UTF_8);
        try {
            return envelope.encrypt(plaintext, context(resourceType, resourceId, field)).encode();
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    public String decrypt(String actor, String resourceType, String resourceId, String field, String stored) {
        byte[] context = context(resourceType, resourceId, field);
        String object = object(resourceType, resourceId, field);
        byte[] plaintext;
        try {
            plaintext = envelope.decrypt(EncryptedField.decode(stored), context);
        } catch (CryptoException e) {
            record(actor, AuditEventType.DATA_DECRYPTED, object, "decrypt", "FAILED:" + reason(e));
            throw e;
        }
        try {
            String value = new String(plaintext, StandardCharsets.UTF_8);
            record(actor, AuditEventType.DATA_DECRYPTED, object, "decrypt", "SUCCESS");
            return value;
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    public String rewrap(String actor, String resourceType, String resourceId, String field, String stored) {
        return transform(actor, AuditEventType.DATA_KEY_REWRAPPED, "rewrap", resourceType, resourceId, field,
                stored, encrypted -> envelope.rewrap(encrypted, context(resourceType, resourceId, field)));
    }

    public String reencrypt(String actor, String resourceType, String resourceId, String field, String stored) {
        return transform(actor, AuditEventType.DATA_REENCRYPTED, "reencrypt", resourceType, resourceId, field,
                stored, encrypted -> envelope.reencrypt(encrypted, context(resourceType, resourceId, field)));
    }

    public int keyVersionOf(String stored) {
        return EncryptedField.decode(stored).keyVersion();
    }

    private String transform(String actor, AuditEventType type, String operation, String resourceType,
            String resourceId, String field, String stored, UnaryOperator<EncryptedField> change) {
        String object = object(resourceType, resourceId, field);
        EncryptedField result;
        try {
            result = change.apply(EncryptedField.decode(stored));
        } catch (CryptoException e) {
            record(actor, type, object, operation, "FAILED:" + reason(e));
            throw e;
        }
        record(actor, type, object, operation, "SUCCESS:v" + result.keyVersion());
        return result.encode();
    }

    private void record(String actor, AuditEventType type, String object, String operation, String result) {
        auditLog.append(new AuditRecord(clock.instant(), type, actor, object, operation, result));
    }

    private static String reason(CryptoException e) {
        if (e instanceof UnknownKeyVersionException) {
            return "UNKNOWN_KEY";
        }
        return e instanceof IntegrityException ? "INTEGRITY" : "ERROR";
    }

    private static byte[] context(String resourceType, String resourceId, String field) {
        return String.join("\n", part(resourceType), part(resourceId), part(field)).getBytes(StandardCharsets.UTF_8);
    }

    private static String object(String resourceType, String resourceId, String field) {
        return resourceType + ":" + resourceId + "/" + field;
    }

    private static String part(String value) {
        Objects.requireNonNull(value, "context part");
        if (!Validation.isIdentifier(value)) {
            throw new IllegalArgumentException("invalid field context");
        }
        return value;
    }
}
