package com.capstone.detection.data;

/**
 * 중복 행 검사용 long 해시셋 (Long 객체 박싱 없이 메모리 절약).
 */
final class LongHashSet {

    private static final long EMPTY = 0L;
    private long[] table;
    private int size;
    private boolean containsZero;

    LongHashSet(int expected) {
        int cap = Integer.highestOneBit(Math.max(16, expected * 2 - 1)) << 1;
        table = new long[cap];
    }

    /** 새로 추가되면 true, 이미 있으면 false */
    boolean add(long key) {
        if (key == EMPTY) {
            if (containsZero) {
                return false;
            }
            containsZero = true;
            size++;
            return true;
        }
        if ((size + 1) * 2 > table.length) {
            rehash();
        }
        int mask = table.length - 1;
        int i = mix(key) & mask;
        while (table[i] != EMPTY) {
            if (table[i] == key) {
                return false;
            }
            i = (i + 1) & mask;
        }
        table[i] = key;
        size++;
        return true;
    }

    int size() {
        return size;
    }

    private void rehash() {
        long[] old = table;
        table = new long[old.length * 2];
        int mask = table.length - 1;
        for (long k : old) {
            if (k != EMPTY) {
                int i = mix(k) & mask;
                while (table[i] != EMPTY) {
                    i = (i + 1) & mask;
                }
                table[i] = k;
            }
        }
    }

    private static int mix(long k) {
        k ^= (k >>> 33);
        k *= 0xff51afd7ed558ccdL;
        k ^= (k >>> 33);
        return (int) k;
    }

    /** float 배열 + 라벨에 대한 64bit 해시 */
    static long hash(float[] row, int label) {
        long h = 0xcbf29ce484222325L ^ label;
        for (float v : row) {
            h ^= Float.floatToIntBits(v == 0.0f ? 0.0f : v); // -0.0 과 0.0 을 같게 취급
            h *= 0x100000001b3L;
            h ^= (h >>> 29);
        }
        return h == EMPTY ? 1L : h;
    }
}
