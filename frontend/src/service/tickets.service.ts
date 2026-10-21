import api from './api.service';

export type TicketStatus =
  | 'new' | 'triage' | 'investigating' | 'resolved' | 'false_positive' | 'closed';
export type TicketSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface Ticket {
  id: number;
  title: string;
  description: string;
  severity: TicketSeverity;
  status: TicketStatus;
  attack_type: string | null;
  investigation_notes: string;
  created_by_id: number | null;
  assigned_to_id: number | null;
  attack_id: number | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

export const ticketsService = {
  list: () => api.get<Ticket[]>('/tickets').then((r) => r.data),
  get: (id: number) => api.get<Ticket>(`/tickets/${id}`).then((r) => r.data),
  create: (payload: { title: string; description?: string; severity?: TicketSeverity; status?: TicketStatus }) =>
    api.post<Ticket>('/tickets', payload).then((r) => r.data),
  qualify: (id: number, isAttack: boolean) =>
    api.patch<Ticket>(`/tickets/${id}/qualify`, null, { params: { is_attack: isAttack } }).then((r) => r.data),
  characterize: (id: number, attackType: string, notes = '') =>
    api.patch<Ticket>(`/tickets/${id}/characterize`, null, {
      params: { attack_type: attackType, investigation_notes: notes },
    }).then((r) => r.data),
  resolve: (id: number) =>
    api.patch<Ticket>(`/tickets/${id}/resolve`).then((r) => r.data),
  blockIp: (id: number) =>
    api.post<{ blocked: boolean; ip: string; detail: string }>(`/tickets/${id}/block-ip`).then((r) => r.data),
  close: (id: number) =>
    api.patch<Ticket>(`/tickets/${id}/close`).then((r) => r.data),
};
