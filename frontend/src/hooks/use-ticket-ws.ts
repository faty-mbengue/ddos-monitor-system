import { useCallback } from 'react';
import { useWebSocket } from './use-websocket';

export type TicketEvent = {
  type: 'ticket_created' | 'ticket_qualified' | 'ticket_characterized' | 'ticket_resolved' | string;
  ticket: {
    id: number;
    title: string;
    severity: string;
    status: string;
    attack_type?: string | null;
    assigned_to_id?: number | null;
    updated_at?: string;
  };
};

/**
 * Abonnement au canal /ws/tickets : rafraîchit la liste des tickets
 * à chaque événement de création, qualification, caractérisation ou résolution.
 */
export function useTicketWs(onEvent: (event: TicketEvent) => void) {
  const handler = useCallback((payload: unknown) => {
    const msg = payload as TicketEvent & { type?: string };
    if (!msg?.type || msg.type === 'connected') return;
    onEvent(msg);
  }, [onEvent]);

  return useWebSocket<TicketEvent>({
    channel: 'tickets',
    onMessage: handler,
  });
}
