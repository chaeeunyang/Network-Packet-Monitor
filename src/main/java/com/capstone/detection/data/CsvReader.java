package com.capstone.detection.data;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.GZIPInputStream;

/**
 * 가벼운 CSV 리더.
 *
 * <ul>
 *   <li>CICIDS2017 CSV 는 UTF-8 이 아닌 바이트(Web Attack 라벨의 "–")가 섞여 있어 잘못된 바이트는 대체 문자로 치환</li>
 *   <li>.csv.gz (Packet Analysis 의 ml_data 파티션) 도 그대로 읽음</li>
 *   <li>큰따옴표로 감싼 필드 지원</li>
 * </ul>
 */
public class CsvReader implements Closeable {

    private final BufferedReader reader;
    private final String[] header;
    private long lineNumber = 1;

    public CsvReader(InputStream in) throws IOException {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        this.reader = new BufferedReader(new InputStreamReader(in, decoder), 1 << 20);
        String first = reader.readLine();
        if (first == null) {
            throw new IOException("빈 CSV 파일입니다.");
        }
        this.header = split(first.replace("\uFEFF", ""));
    }

    public static CsvReader open(Path path) throws IOException {
        InputStream in = Files.newInputStream(path);
        if (path.getFileName().toString().toLowerCase().endsWith(".gz")) {
            in = new GZIPInputStream(in, 1 << 16);
        }
        return new CsvReader(in);
    }

    public String[] header() {
        return header;
    }

    /** 다음 행. 파일 끝이면 null. 빈 줄은 건너뛴다. */
    public String[] next() throws IOException {
        String line;
        while ((line = reader.readLine()) != null) {
            lineNumber++;
            if (!line.isBlank()) {
                return split(line);
            }
        }
        return null;
    }

    public long lineNumber() {
        return lineNumber;
    }

    static String[] split(String line) {
        if (line.indexOf('"') < 0) {
            return line.split(",", -1);
        }
        List<String> fields = new ArrayList<>();
        StringBuilder sb = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                        sb.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    sb.append(c);
                }
            } else if (c == '"') {
                inQuotes = true;
            } else if (c == ',') {
                fields.add(sb.toString());
                sb.setLength(0);
            } else {
                sb.append(c);
            }
        }
        fields.add(sb.toString());
        return fields.toArray(String[]::new);
    }

    /** 숫자 파싱. 빈 값/NaN/Infinity/파싱 실패는 NaN 으로 반환. */
    public static double parseNumber(String s) {
        if (s == null) {
            return Double.NaN;
        }
        String t = s.strip();
        if (t.isEmpty()) {
            return Double.NaN;
        }
        try {
            double v = Double.parseDouble(t);
            return Double.isFinite(v) ? v : Double.NaN;
        } catch (NumberFormatException e) {
            return Double.NaN;
        }
    }

    @Override
    public void close() throws IOException {
        reader.close();
    }
}
