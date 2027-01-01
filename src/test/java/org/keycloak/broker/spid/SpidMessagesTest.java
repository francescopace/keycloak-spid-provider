package org.keycloak.broker.spid;

import static org.junit.Assert.*;

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

import org.junit.Test;
import org.keycloak.services.messages.Messages;

public class SpidMessagesTest {
    private static Properties messages(Locale locale) throws IOException {
        // Read each resource directly so a fallback language cannot hide a missing translation.
        String path = "/theme-resources/messages/messages_" + locale.getLanguage() + ".properties";
        Properties messages = new Properties();
        try (var stream = SpidMessagesTest.class.getResourceAsStream(path)) {
            assertNotNull(path, stream);
            messages.load(new InputStreamReader(stream, StandardCharsets.UTF_8));
        }
        return messages;
    }

    @Test
    public void englishAndItalianProvideTheSameMessages() throws IOException {
        var english = messages(Locale.ENGLISH);
        var italian = messages(Locale.ITALIAN);
        assertEquals(italian.stringPropertyNames(), english.stringPropertyNames());
        for (String code : List.of("18", "21", "42", "52", "55", "56", "62")) {
            String key = "SpidSamlCheck_" + code;
            assertTrue(key, english.containsKey(key));
        }
    }

    @Test
    public void translatesOnlyKnownSpidStatusCodes() throws IOException {
        for (Locale locale : List.of(Locale.ENGLISH, Locale.ITALIAN)) {
            var bundle = messages(locale);
            for (int code = 0; code <= 999; code++) {
                String key = "SpidFault_ErrorCode_nr" + code;
                String expected = bundle.containsKey(key) ? key : "SpidFault_unknown";
                assertTrue(bundle.containsKey(expected));
                assertEquals(expected, SpidAuthenticationCallback.statusMessageKey("ErrorCode nr" + code));
            }
        }
        String fallback = Messages.IDENTITY_PROVIDER_UNEXPECTED_ERROR;
        assertEquals(fallback, SpidAuthenticationCallback.statusMessageKey(null));
        assertEquals(fallback, SpidAuthenticationCallback.statusMessageKey(fallback));
        for (String message : List.of("ErrorCode nr25 - annullato", "Unknown status", "ErrorCode nr02")) {
            assertEquals("SpidFault_unknown", SpidAuthenticationCallback.statusMessageKey(message));
        }
    }

    @Test
    public void errorsRenderWithoutExposingMessageKeys() throws IOException {
        for (Locale locale : List.of(Locale.ENGLISH, Locale.ITALIAN)) {
            var bundle = messages(locale);
            for (String key : bundle.stringPropertyNames()) {
                String text = new MessageFormat(bundle.getProperty(key), locale).format(new Object[0]);
                assertFalse(key, text.isBlank());
                assertFalse(key, text.contains(key));
            }
        }
    }
}
