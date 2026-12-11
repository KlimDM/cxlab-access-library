package ru.cxlab.access.token;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import ru.cxlab.access.crypto.Randomness;
import ru.cxlab.access.crypto.signature.TokenSigner;
import ru.cxlab.access.token.exception.InvalidTokenException;
import ru.cxlab.access.token.session.Session;

public final class TokenService {

    private static final String VERSION = "v1";
    private static final Pattern FIELD = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private final TokenSigner signer;
    private final TokenStore store;
    private final TokenSettings settings;
    private final Clock clock;
    private final Randomness random;

    public TokenService(TokenSigner signer, TokenStore store, TokenSettings settings, Clock clock,
            Randomness random) {
        this.signer = Objects.requireNonNull(signer, "signer");
        this.store = Objects.requireNonNull(store, "store");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
    }

    public String issue(Session session) {
        Objects.requireNonNull(session, "session");
        Instant now = clock.instant();
        AccessToken token = new AccessToken(random.identifier(), session.id(), session.accountId(),
                session.activeRoles(), now, now.plus(settings.tokenLifetime()), signer.keyId());
        byte[] payload = encode(token);
        String result = ENCODER.encodeToString(payload) + "." + ENCODER.encodeToString(signer.sign(payload));
        store.recordIssued(token);
        return result;
    }

    public Duration lifetime() {
        return settings.tokenLifetime();
    }

    public AccessToken verify(String token) {
        if (token == null) {
            throw new InvalidTokenException(TokenFailure.MALFORMED);
        }
        int dot = token.indexOf('.');
        if (dot <= 0 || dot != token.lastIndexOf('.') || token.length() > 4096) {
            throw new InvalidTokenException(TokenFailure.MALFORMED);
        }
        byte[] payload;
        byte[] signature;
        try {
            payload = DECODER.decode(token.substring(0, dot));
            signature = DECODER.decode(token.substring(dot + 1));
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException(TokenFailure.MALFORMED);
        }
        AccessToken parsed = decode(payload);
        if (!parsed.keyId().equals(signer.keyId())) {
            throw new InvalidTokenException(TokenFailure.UNKNOWN_KEY);
        }
        if (!signer.verify(payload, signature)) {
            throw new InvalidTokenException(TokenFailure.BAD_SIGNATURE);
        }
        if (!clock.instant().isBefore(parsed.expiresAt())) {
            throw new InvalidTokenException(TokenFailure.EXPIRED);
        }
        if (store.isRevoked(parsed.id())) {
            throw new InvalidTokenException(TokenFailure.REVOKED);
        }
        return parsed;
    }

    public void revoke(AccessToken token) {
        store.revoke(token.id());
    }

    public int revokeAllForAccount(String accountId) {
        return store.revokeAllForAccount(accountId);
    }

    public int revokeAllForSession(String sessionId) {
        return store.revokeAllForSession(sessionId);
    }

    private static byte[] encode(AccessToken token) {
        StringBuilder text = new StringBuilder(VERSION);
        for (String field : new String[] {token.id(), token.sessionId(), token.accountId(), token.keyId()}) {
            text.append('\n').append(requireField(field));
        }
        text.append('\n').append(token.issuedAt().getEpochSecond());
        text.append('\n').append(token.expiresAt().getEpochSecond());
        token.roles().forEach(TokenService::requireField);
        text.append('\n').append(String.join(",", new TreeSet<>(token.roles())));
        return text.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static AccessToken decode(byte[] payload) {
        String[] parts = new String(payload, StandardCharsets.UTF_8).split("\n", -1);
        if (parts.length != 8 || !VERSION.equals(parts[0])) {
            throw new InvalidTokenException(TokenFailure.MALFORMED);
        }
        try {
            Set<String> roles = parts[7].isEmpty()
                    ? Set.of()
                    : new LinkedHashSet<>(Arrays.asList(parts[7].split(",")));
            for (int i = 1; i <= 4; i++) {
                requireField(parts[i]);
            }
            roles.forEach(TokenService::requireField);
            return new AccessToken(parts[1], parts[2], parts[3], roles,
                    Instant.ofEpochSecond(Long.parseLong(parts[5])), Instant.ofEpochSecond(Long.parseLong(parts[6])),
                    parts[4]);
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException(TokenFailure.MALFORMED);
        }
    }

    private static String requireField(String value) {
        if (value == null || !FIELD.matcher(value).matches()) {
            throw new IllegalArgumentException("invalid token field");
        }
        return value;
    }
}
