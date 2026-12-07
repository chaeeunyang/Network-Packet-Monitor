package com.capstone.detection.capture;

import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IcmpV6CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.namednumber.ArpOperation;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Pcap4J 패킷 객체 및 표준 .pcap 바이너리 스트림을 ParsedPacket 으로 변환한다.
 */
public final class PcapPacketParser {

    private PcapPacketParser() {
    }

    public static ParsedPacket fromPcap4j(Packet packet, long timestampMicros) {
        if (packet == null) {
            return null;
        }
        int totalLen = packet.length();

        // 1. ARP 패킷 확인
        ArpPacket arp = packet.get(ArpPacket.class);
        if (arp != null) {
            ArpPacket.ArpHeader ah = arp.getHeader();
            boolean isReply = ArpOperation.REPLY.equals(ah.getOperation());
            String senderIp = ah.getSrcProtocolAddr() != null ? ah.getSrcProtocolAddr().getHostAddress() : null;
            String senderMac = ah.getSrcHardwareAddr() != null ? ah.getSrcHardwareAddr().toString() : null;
            String targetIp = ah.getDstProtocolAddr() != null ? ah.getDstProtocolAddr().getHostAddress() : null;
            return new ParsedPacket(
                    timestampMicros, "ARP", 0, totalLen, 0, ah.length(),
                    senderIp, 0, targetIp, 0,
                    false, false, false, false, false, false, false, false, -1,
                    isReply, senderIp, senderMac, targetIp);
        }

        // 2. IPv4 / IPv6 추출
        String srcIp = null;
        String dstIp = null;
        int ipProto = 0;
        int ipHdrLen = 20;

        IpV4Packet ipv4 = packet.get(IpV4Packet.class);
        if (ipv4 != null) {
            srcIp = ipv4.getHeader().getSrcAddr().getHostAddress();
            dstIp = ipv4.getHeader().getDstAddr().getHostAddress();
            ipProto = ipv4.getHeader().getProtocol().value() & 0xFF;
            ipHdrLen = Math.max(20, ipv4.getHeader().length());
        } else {
            IpV6Packet ipv6 = packet.get(IpV6Packet.class);
            if (ipv6 != null) {
                srcIp = ipv6.getHeader().getSrcAddr().getHostAddress();
                dstIp = ipv6.getHeader().getDstAddr().getHostAddress();
                ipProto = ipv6.getHeader().getNextHeader().value() & 0xFF;
                ipHdrLen = Math.max(40, ipv6.getHeader().length());
            }
        }

        if (srcIp == null) {
            return new ParsedPacket(
                    timestampMicros, "OTHER", 0, totalLen, 0, 0,
                    null, 0, null, 0,
                    false, false, false, false, false, false, false, false, -1,
                    false, null, null, null);
        }

        // 3. TCP / UDP / ICMP 세부 추출
        TcpPacket tcp = packet.get(TcpPacket.class);
        if (tcp != null) {
            TcpPacket.TcpHeader th = tcp.getHeader();
            int srcPort = th.getSrcPort().valueAsInt();
            int dstPort = th.getDstPort().valueAsInt();
            int hdrLen = th.length();
            int payloadLen = tcp.getPayload() != null ? tcp.getPayload().length() : 0;
            byte[] rawHdr = th.getRawData();
            boolean ece = rawHdr.length > 13 && (rawHdr[13] & 0x40) != 0;
            boolean cwr = rawHdr.length > 13 && (rawHdr[13] & 0x80) != 0;
            return new ParsedPacket(
                    timestampMicros, "TCP", 6, totalLen, payloadLen, hdrLen,
                    srcIp, srcPort, dstIp, dstPort,
                    th.getFin(), th.getSyn(), th.getRst(), th.getPsh(), th.getAck(), th.getUrg(),
                    ece, cwr, th.getWindowAsInt(),
                    false, null, null, null);
        }

        UdpPacket udp = packet.get(UdpPacket.class);
        if (udp != null) {
            UdpPacket.UdpHeader uh = udp.getHeader();
            int payloadLen = udp.getPayload() != null ? udp.getPayload().length() : 0;
            // CICFlowMeter / CICIDS2017 호환: UDP 헤더 길이는 IP 헤더 기준(기본 20B)으로 기록됨
            int hdrLen = Math.max(ipHdrLen, uh.length());
            return new ParsedPacket(
                    timestampMicros, "UDP", 17, totalLen, payloadLen, hdrLen,
                    srcIp, uh.getSrcPort().valueAsInt(), dstIp, uh.getDstPort().valueAsInt(),
                    false, false, false, false, false, false, false, false, -1,
                    false, null, null, null);
        }

        if (packet.contains(IcmpV4CommonPacket.class) || packet.contains(IcmpV6CommonPacket.class)
                || ipProto == 1 || ipProto == 58) {
            return new ParsedPacket(
                    timestampMicros, "ICMP", ipProto == 58 ? 58 : 1, totalLen, Math.max(0, totalLen - 34), 8,
                    srcIp, 0, dstIp, 0,
                    false, false, false, false, false, false, false, false, -1,
                    false, null, null, null);
        }

        return new ParsedPacket(
                timestampMicros, "OTHER", ipProto, totalLen, 0, 0,
                srcIp, 0, dstIp, 0,
                false, false, false, false, false, false, false, false, -1,
                false, null, null, null);
    }

    /**
     * Npcap(네이티브 라이브러리)이 설치되지 않은 환경에서도 표준 libpcap(.pcap) 파일을 파싱할 수 있는 순수 Java 리더.
     */
    public static long readClassicPcapPureJava(Path pcapFile, Consumer<ParsedPacket> consumer) throws IOException {
        try (InputStream fis = Files.newInputStream(pcapFile);
             DataInputStream in = new DataInputStream(new BufferedInputStream(fis, 1 << 16))) {

            byte[] globalHdr = in.readNBytes(24);
            if (globalHdr.length < 24) {
                throw new IOException("유효한 PCAP 파일이 아닙니다 (헤더 길이 부족).");
            }

            int magicBig = ByteBuffer.wrap(globalHdr, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
            ByteOrder order;
            boolean nanoPrecision = false;
            if (magicBig == 0xa1b2c3d4) {
                order = ByteOrder.BIG_ENDIAN;
            } else if (magicBig == 0xd4c3b2a1) {
                order = ByteOrder.LITTLE_ENDIAN;
            } else if (magicBig == 0xa1b23c4d) {
                order = ByteOrder.BIG_ENDIAN;
                nanoPrecision = true;
            } else if (magicBig == 0x4d3cb2a1) {
                order = ByteOrder.LITTLE_ENDIAN;
                nanoPrecision = true;
            } else {
                throw new IOException("지원하지 않는 PCAP 포맷입니다 (표준 .pcap 형식을 사용하거나 Npcap을 설치하세요).");
            }

            int linkType = ByteBuffer.wrap(globalHdr, 20, 4).order(order).getInt();
            byte[] recHdr = new byte[16];
            long count = 0;

            while (true) {
                int read = readFullyOrEof(in, recHdr);
                if (read == 0) break;
                if (read < 16) break;

                ByteBuffer rb = ByteBuffer.wrap(recHdr).order(order);
                long tsSec = Integer.toUnsignedLong(rb.getInt());
                long tsSub = Integer.toUnsignedLong(rb.getInt());
                int inclLen = rb.getInt();
                rb.getInt(); // origLen

                if (inclLen < 0 || inclLen > (1 << 20)) {
                    throw new IOException("비정상적인 패킷 레코드 크기: " + inclLen);
                }
                byte[] raw = in.readNBytes(inclLen);
                if (raw.length < inclLen) break;

                long micros = tsSec * 1_000_000L + (nanoPrecision ? tsSub / 1_000L : tsSub);
                try {
                    Packet pkt;
                    if (linkType == 1) { // Ethernet
                        pkt = EthernetPacket.newPacket(raw, 0, raw.length);
                    } else if (linkType == 101 || (linkType == 0 && raw.length > 4)) { // Raw IP or BSD Loopback
                        int offset = linkType == 0 ? 4 : 0;
                        int ver = (raw[offset] >>> 4) & 0x0F;
                        pkt = ver == 6
                                ? IpV6Packet.newPacket(raw, offset, raw.length - offset)
                                : IpV4Packet.newPacket(raw, offset, raw.length - offset);
                    } else {
                        pkt = EthernetPacket.newPacket(raw, 0, raw.length);
                    }
                    ParsedPacket parsed = fromPcap4j(pkt, micros);
                    if (parsed != null) {
                        consumer.accept(parsed);
                        count++;
                    }
                } catch (Exception ignored) {
                    // 손상된 단일 프레임은 무시하고 계속 진행
                }
            }
            return count;
        }
    }

    private static int readFullyOrEof(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            try {
                int r = in.read(buf, total, buf.length - total);
                if (r < 0) return total;
                total += r;
            } catch (EOFException e) {
                return total;
            }
        }
        return total;
    }
}
