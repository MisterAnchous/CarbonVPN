// SPDX-License-Identifier: GPL-3.0-only
package constant

// A single UDP socket can send both explicitly direct and protected traffic.
// Keep per-destination senders on CarbonVPN's two inbounds. Other listeners
// (notably TProxy) depend on the upstream source-only key for write-back.
func carbonPacketKey(packet UDPPacket, m *Metadata) string {
	if m.Type != TUN && m.Type != SOCKS5 {
		return packet.LocalAddr().String()
	}
	// One string allocation in the IP path, including IPv6.
	var scratch [112]byte
	key := append(scratch[:0], byte(m.Type))
	if m.SourceValid() {
		key = m.SourceAddrPort().AppendTo(key)
	} else {
		key = append(key, packet.LocalAddr().String()...)
	}
	key = append(key, 0, byte(m.DstPort>>8), byte(m.DstPort))
	if m.DstIP.IsValid() {
		key = m.DstIP.Unmap().AppendTo(key)
	}
	key = append(key, 0)
	key = append(key, m.Host...)
	return string(key)
}
