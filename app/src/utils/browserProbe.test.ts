import { describe, expect, it } from 'vitest';
import { checkTimezoneConsistency, classifyWebRTCIPs, isPrivateOrLocalIP } from './browserProbe';

describe('browserProbe helpers', () => {
  it('identifies private, TUN Fake-IP, CGNAT, and local IPs', () => {
    expect(isPrivateOrLocalIP('192.168.1.10')).toBe(true);
    expect(isPrivateOrLocalIP('172.18.0.5')).toBe(true);
    expect(isPrivateOrLocalIP('10.0.0.1')).toBe(true);
    expect(isPrivateOrLocalIP('198.18.0.1')).toBe(true);
    expect(isPrivateOrLocalIP('198.19.255.2')).toBe(true);
    expect(isPrivateOrLocalIP('100.64.0.12')).toBe(true);
    expect(isPrivateOrLocalIP('222.212.219.60')).toBe(false);
    expect(isPrivateOrLocalIP('198.51.100.42')).toBe(false);
  });

  it('flags WebRTC leak only when public IP differs from exit IPs', () => {
    expect(classifyWebRTCIPs(['192.168.1.5', '198.18.0.1', '198.51.100.42'], ['198.51.100.42'])).toBe(false);
    expect(classifyWebRTCIPs(['198.18.0.1', '222.212.219.60'], ['198.247.70.76'])).toBe(true);
  });

  it('detects timezone mismatch against exit country', () => {
    expect(checkTimezoneConsistency('Asia/Shanghai', 'US').mismatch).toBe(true);
    expect(checkTimezoneConsistency('America/Los_Angeles', 'US').mismatch).toBe(false);
    expect(checkTimezoneConsistency('Asia/Tokyo', 'JP').mismatch).toBe(false);
  });
});
