package com.capstone.detection.capture;

/**
 * 실시간 네트워크 인터페이스 또는 PCAP 파일에서 추출한 단일 패킷 메타데이터.
 */
public record ParsedPacket(
        long timestampMicros,
        String protocolType,
        int ipProtocolNumber,
        int packetLength,
        int payloadLength,
        int headerLength,
        String srcIp,
        int srcPort,
        String dstIp,
        int dstPort,
        boolean fin,
        boolean syn,
        boolean rst,
        boolean psh,
        boolean ack,
        boolean urg,
        boolean ece,
        boolean cwr,
        int tcpWindow,
        boolean arpReply,
        String arpSenderIp,
        String arpSenderMac,
        String arpTargetIp) {

    public boolean isIpFlowCandidate() {
        return srcIp != null && dstIp != null
                && ("TCP".equals(protocolType) || "UDP".equals(protocolType) || "ICMP".equals(protocolType));
    }
}
