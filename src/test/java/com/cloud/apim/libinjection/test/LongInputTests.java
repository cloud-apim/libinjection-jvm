package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.LibInjection;
import com.cloud.apim.libinjection.impl.H5State;
import com.cloud.apim.libinjection.impl.Html5Flags;
import com.cloud.apim.libinjection.impl.LibInjectionHTML5;
import org.junit.Test;

import static org.junit.Assert.*;

public class LongInputTests {

    private static final int LONG = 200000;

    private static String repeat(String unit) {
        StringBuilder sb = new StringBuilder(LONG + unit.length());
        while (sb.length() < LONG) {
            sb.append(unit);
        }
        return sb.toString();
    }

    private static String tokens(String input, Html5Flags flags) {
        H5State hs = new H5State();
        LibInjectionHTML5.libinjection_h5_init(hs, input, input.length(), flags);
        StringBuilder sb = new StringBuilder();
        while (LibInjectionHTML5.libinjection_h5_next(hs) != 0) {
            sb.append(hs.token_type).append(':')
              .append(input, hs.token_start_pos, hs.token_start_pos + hs.token_len).append(' ');
        }
        return sb.toString().trim();
    }

    @Test
    public void testSlashesBetweenAttributes() {
        assertEquals("TAG_NAME_OPEN:a ATTR_NAME:b ATTR_NAME:c TAG_NAME_CLOSE:>", tokens("<a / // b// / c>", Html5Flags.DATA_STATE));
        assertEquals("TAG_NAME_OPEN:a TAG_NAME_SELFCLOSE:/>", tokens("<a // / />", Html5Flags.DATA_STATE));
        assertEquals("TAG_NAME_OPEN:a TAG_NAME_CLOSE:>", tokens("<a // / >", Html5Flags.DATA_STATE));
        assertEquals("ATTR_NAME:b ATTR_VALUE:c TAG_NAME_SELFCLOSE:/>", tokens("//b='c'//>", Html5Flags.VALUE_NO_QUOTE));
        assertEquals("", tokens("/ /", Html5Flags.VALUE_NO_QUOTE));
        assertEquals("", tokens("/", Html5Flags.VALUE_NO_QUOTE));
    }

    @Test
    public void testLongSeparators() {
        for (String slashes : new String[]{repeat("/"), repeat("/ "), repeat("/\0")}) {
            assertFalse(LibInjection.isXSS(slashes));
            assertFalse(LibInjection.isXSS("<a " + slashes));
            assertFalse(LibInjection.isSQLi(slashes));
            // what comes after them is still read
            assertTrue(LibInjection.isXSS("<a " + slashes + "onclick=x>"));
            assertTrue(LibInjection.isXSS("<a b='c'" + slashes + "onclick=x>"));
            assertTrue(LibInjection.isXSS("<a b " + slashes + "onclick=x>"));
            assertTrue(LibInjection.isXSS("<a " + slashes + "><script>"));
        }
    }

    @Test
    public void testLongInputs() {
        String[] starts = {"", "<", "<a ", "<a b=", "<a b='", "</", "<!", "<!--", "<?", "<%", "<![CDATA["};
        for (String start : starts) {
            for (char c = 0; c < 128; c++) {
                String input = start + repeat(String.valueOf(c));
                LibInjection.isXSS(input);
                if (start.isEmpty()) {
                    LibInjection.isSQLi(input);
                }
            }
        }
    }
}
