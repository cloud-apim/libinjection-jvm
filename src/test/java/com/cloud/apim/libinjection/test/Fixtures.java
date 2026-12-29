package com.cloud.apim.libinjection.test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Reads the test files of libinjection and libinjection-go (see setup.sh).
 */
final class Fixtures {

    private static final String[] ROOTS = {"test-data", "../test-data", "libinjection-jvm/test-data"};
    private static final String[] PROJECTS = {"libinjection", "libinjection-go"};
    private static final String TEST = "--TEST--\n";
    private static final String INPUT = "\n--INPUT--\n";
    private static final String EXPECTED = "\n--EXPECTED--\n";

    private Fixtures() {
    }

    /**
     * @param marker the part of the file name that identifies the kind of test
     * @return the name, the input and the expected output of each test
     */
    static Collection<Object[]> load(String marker) throws IOException {
        List<Object[]> testCases = new ArrayList<>();
        for (String project : PROJECTS) {
            Path dir = findTestsDir(project);
            if (dir == null) {
                System.err.println("Warning: tests of " + project + " not found, skipping its " + marker + " tests (run setup.sh)");
                continue;
            }
            List<Path> files;
            try (Stream<Path> list = Files.list(dir)) {
                files = list.filter(p -> p.getFileName().toString().contains(marker)).sorted().collect(Collectors.toList());
            }
            for (Path file : files) {
                testCases.add(read(project, file));
            }
        }
        return testCases;
    }

    private static Path findTestsDir(String project) {
        for (String root : ROOTS) {
            Path p = Paths.get(root, project, "tests");
            if (Files.exists(p)) {
                return p;
            }
        }
        return null;
    }

    private static Object[] read(String project, Path file) throws IOException {
        String name = project + "/" + file.getFileName();
        String content = decode(Files.readAllBytes(file)) + "\n";
        int input = content.indexOf(INPUT);
        int expected = content.indexOf(EXPECTED, input + INPUT.length() - 1);
        if (!content.startsWith(TEST) || input == -1 || expected == -1) {
            throw new IOException("malformed test file: " + name);
        }
        return new Object[]{
            name,
            rtrim(content.substring(Math.min(input + INPUT.length(), expected), expected)),
            rtrim(content.substring(expected + EXPECTED.length()))
        };
    }

    /**
     * Some files contain raw bytes: they are read as one character per byte.
     */
    private static String decode(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            return new String(bytes, StandardCharsets.ISO_8859_1);
        }
    }

    /**
     * Same as modp_rtrim in the test driver of the C version: null characters are kept.
     */
    static String rtrim(String s) {
        int len = s.length();
        while (len > 0 && " \n\t\r".indexOf(s.charAt(len - 1)) != -1) {
            len--;
        }
        return s.substring(0, len);
    }
}
