import { useCallback, useEffect, useState } from 'react';

import { CharacterizeModal } from '@/components/shared/characterize-modal';
import { TicketCard } from '@/components/shared/TicketCard';
import { useAuth } from '@/hooks/use-auth';
import { useTicketWs, type TicketEvent } from '@/hooks/use-ticket-ws';
import { ticketsService, type Ticket } from '@/service/tickets.service';

export default function IncidentsPage() {
  const { user } = useAuth();
  const [tickets, setTickets] = useState<Ticket[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalTicket, setModalTicket] = useState<Ticket | null>(null);

  const refresh = useCallback(async () => {
    try {
      const data = await ticketsService.list();
      setTickets(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erreur de chargement');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const handleWsEvent = useCallback(
    (event: TicketEvent) => {
      console.log('[WS tickets]', event.type, event.ticket);
      refresh();
    },
    [refresh]
  );

  const wsState = useTicketWs(handleWsEvent);

  const handleQualify = async (id: number, isAttack: boolean) => {
    await ticketsService.qualify(id, isAttack);
    refresh();
  };

  const handleCharacterize = async (id: number, attackType: string) => {
    await ticketsService.characterize(id, attackType);
    refresh();
  };

  const handleResolve = async (id: number) => {
    await ticketsService.resolve(id);
    refresh();
  };

  const handleBlockIp = async (ticket: Ticket) => {
    if (!window.confirm(`Bloquer l'IP source du ticket #${ticket.id} ?`)) return;
    try {
      const data = await ticketsService.blockIp(ticket.id);
      if (data.blocked) {
        alert(`✅ IP ${data.ip} bloquée avec succès`);
        // Recharger la liste
        const refreshed = await ticketsService.list();
        setTickets(refreshed);
      } else {
        alert(`❌ ${data.detail || 'Erreur blocage'}`);
      }
    } catch (err: any) {
      alert(`❌ Erreur : ${err.message || err}`);
    }
  };

  const handleClose = async (ticket: Ticket) => {
    if (!window.confirm(`Clôturer définitivement le ticket #${ticket.id} ?\n\n⚠️ L'IP source doit être bloquée au préalable.`)) return;
    try {
      await ticketsService.close(ticket.id);
      alert(`✅ Ticket #${ticket.id} clôturé`);
      const refreshed = await ticketsService.list();
      setTickets(refreshed);
    } catch (err: any) {
      alert(`❌ ${err.message || err}`);
    }
  };

  // Filtrage selon le role
  const visibleTickets = tickets.filter((t) => {
    if (user?.role === 'analyst_1') return t.status === 'new' || t.status === 'triage';
    if (user?.role === 'analyst_2') return t.status === 'investigating';
    return true;
  });

  const title =
    user?.role === 'analyst_1'
      ? '🚨 Alertes à qualifier'
      : user?.role === 'analyst_2'
        ? '🔍 Investigations en cours'
        : '📊 Supervision des incidents';

  if (loading) {
    return <div className="p-6 text-muted-foreground">Chargement des incidents…</div>;
  }

  return (
    <div className="p-6 space-y-4">
      <div className="flex justify-between items-center">
        <h2 className="text-2xl font-bold">{title}</h2>
        <div className="flex items-center gap-3">
          <span
            className={`inline-flex items-center gap-1 text-xs ${
              wsState === 'open' ? 'text-green-600' : 'text-muted-foreground'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                wsState === 'open' ? 'bg-green-500' : 'bg-gray-400'
              }`}
            />
            {wsState === 'open' ? 'Temps réel' : 'Hors ligne'}
          </span>
          <button
            onClick={refresh}
            className="px-3 py-1 bg-muted hover:bg-muted/80 rounded text-sm"
          >
            Rafraîchir
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 bg-red-100 text-red-800 rounded text-sm">{error}</div>
      )}

      {visibleTickets.length === 0 ? (
        <p className="text-muted-foreground">Aucun ticket pour le moment.</p>
      ) : (
        <div className="grid gap-3">
          {visibleTickets.map((t) => (
            <TicketCard
              key={t.id}
              ticket={t}
              role={user?.role}
              onQualify={handleQualify}
              onCharacterizeClick={setModalTicket}
              onResolve={handleResolve}
              onBlockIp={handleBlockIp}
              onClose={handleClose}
            />
          ))}
        </div>
      )}

      {modalTicket && (
        <CharacterizeModal
          ticket={modalTicket}
          onClose={() => setModalTicket(null)}
          onSuccess={refresh}
          onCharacterize={handleCharacterize}
        />
      )}
    </div>
  );
}
