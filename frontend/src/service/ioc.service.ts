import api from './api.service';

export interface IOCCreate {
  source_ip: string;
  source_country?: string;
  source_reputation: 'unknown' | 'suspicious' | 'malicious';
  destination_ip: string;
  destination_port: number;
  destination_service?: string;
  attack_type: string;
  protocol: string;
  tcp_flags?: string;
  duration_seconds?: number;
  flows_count: number;
  packets_per_second?: number;
  bytes_per_second?: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  verdict: 'true_positive' | 'false_positive' | 'suspicious';
  investigation_notes: string;
}

export interface IOC extends IOCCreate {
  id: number;
  attack_id: number;
  created_by: string;
  created_at: string;
}

export const iocService = {
  create: (attackId: number, payload: IOCCreate) =>
    api.post<IOC>(`/ioc?attack_id=${attackId}`, payload).then((r) => r.data),

  listForAttack: (attackId: number) =>
    api.get<IOC[]>(`/ioc/${attackId}`).then((r) => r.data),
};
