import { useQuery } from '@tanstack/react-query';
import { FileText, Loader2 } from 'lucide-react';

import { PageHeader } from '@/components/shared/app-layout';
import api from '@/service/api.service';
import type { Ticket } from '@/service/tickets.service';

export default function ReportsPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ['reports'],
    queryFn: async () => {
      const res = await api.get<Ticket[]>('/tickets');
      // Filtrer les tickets avec un rapport envoye (attack_type defini)
      return res.data.filter((t) => t.attack_type !== null);
    },
    refetchInterval: 30000,
  });

  if (isLoading) {
    return (
      <div className="min-w-0">
        <PageHeader
          title="Rapports envoyes"
          subtitle="Historique des rapports PDF"
          icon={FileText}
        />
        <div className="flex flex-col items-center gap-3 py-24 text-muted-foreground">
          <Loader2 className="w-7 h-7 animate-spin text-primary" />
          <p className="text-sm">Chargement des rapports...</p>
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="min-w-0">
        <PageHeader
          title="Rapports envoyes"
          subtitle="Historique des rapports PDF"
          icon={FileText}
        />
        <div className="p-6 text-center text-muted-foreground">
          <p className="text-sm">Impossible de charger les rapports.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-w-0">
      <PageHeader
        title="Rapports envoyes"
        subtitle={`${data.length} rapport(s) avec PDF envoye(s)`}
        icon={FileText}
      />

      {data.length === 0 ? (
        <div className="p-6 text-center text-muted-foreground">
          <FileText className="w-12 h-12 mx-auto mb-3 opacity-40" aria-hidden />
          <p className="font-semibold">Aucun rapport envoye</p>
          <p className="text-sm mt-1">
            Les tickets caracterises (avec type d'attaque) apparaitront ici.
          </p>
        </div>
      ) : (
        <div className="p-6">
          <div className="rounded-xl border bg-card overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-muted/50">
                <tr className="text-left">
                  <th className="p-3 font-semibold">#</th>
                  <th className="p-3 font-semibold">Titre</th>
                  <th className="p-3 font-semibold">Type attaque</th>
                  <th className="p-3 font-semibold">Severite</th>
                  <th className="p-3 font-semibold">Statut</th>
                  <th className="p-3 font-semibold">Date</th>
                </tr>
              </thead>
              <tbody>
                {data.map((ticket) => (
                  <tr key={ticket.id} className="border-t hover:bg-muted/30">
                    <td className="p-3 font-mono text-xs">#{ticket.id}</td>
                    <td className="p-3">{ticket.title}</td>
                    <td className="p-3 font-mono text-xs">{ticket.attack_type || '-'}</td>
                    <td className="p-3">
                      <span
                        className={
                          'px-2 py-0.5 rounded text-xs border ' +
                          (ticket.severity === 'critical'
                            ? 'bg-red-100 text-red-800 border-red-200'
                            : ticket.severity === 'high'
                            ? 'bg-orange-100 text-orange-800 border-orange-200'
                            : ticket.severity === 'medium'
                            ? 'bg-yellow-100 text-yellow-800 border-yellow-200'
                            : 'bg-blue-100 text-blue-800 border-blue-200')
                        }
                      >
                        {ticket.severity}
                      </span>
                    </td>
                    <td className="p-3 text-muted-foreground">{ticket.status}</td>
                    <td className="p-3 text-muted-foreground text-xs">
                      {new Date(ticket.updated_at).toLocaleString('fr-FR')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
