import type { Ticket } from '@/service/tickets.service';

const severityClasses: Record<string, string> = {
  low: 'bg-blue-100 text-blue-800 border-blue-200',
  medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
  high: 'bg-orange-100 text-orange-800 border-orange-200',
  critical: 'bg-red-100 text-red-800 border-red-200',
};

const statusLabels: Record<string, string> = {
  new: '🆕 Nouveau',
  triage: '🔍 Triage',
  investigating: '🔬 Investigation',
  resolved: '✅ Résolu',
  false_positive: '❌ Faux positif',
  closed: '🔒 Clôturé',
};

const statusClasses: Record<string, string> = {
  new: 'bg-gray-100 text-gray-800',
  triage: 'bg-yellow-100 text-yellow-800',
  investigating: 'bg-blue-100 text-blue-800',
  resolved: 'bg-green-100 text-green-800',
  false_positive: 'bg-gray-100 text-gray-600',
  closed: 'bg-slate-200 text-slate-800 font-semibold',
};

interface Props {
  ticket: Ticket;
  role?: string;
  onQualify?: (id: number, isAttack: boolean) => void;
  onCharacterizeClick?: (ticket: Ticket) => void;
  onResolve?: (id: number) => void;
  onBlockIp?: (ticket: Ticket) => void;
  onClose?: (ticket: Ticket) => void;
}

export function TicketCard({
  ticket,
  role,
  onQualify,
  onCharacterizeClick,
  onResolve,
  onBlockIp,
  onClose,
}: Props) {
  const isN3 = role === 'analyst_3' || role === 'admin';
  const canClose = isN3 && (ticket.status === 'investigating' || ticket.status === 'resolved');

  return (
    <div className="border rounded-lg p-4 shadow-sm bg-card space-y-2">
      <div className="flex justify-between items-start gap-3">
        <h3 className="font-semibold text-base">{ticket.title}</h3>
        <span
          className={`px-2 py-0.5 rounded text-xs border ${
            severityClasses[ticket.severity] || 'bg-gray-100 text-gray-800'
          }`}
        >
          {ticket.severity}
        </span>
      </div>

      {ticket.description && (
        <p className="text-sm text-muted-foreground">{ticket.description}</p>
      )}

      <div className="flex flex-wrap gap-3 text-xs">
        <span
          className={`px-2 py-0.5 rounded border ${
            statusClasses[ticket.status] || 'bg-gray-100 text-gray-800'
          }`}
        >
          {statusLabels[ticket.status] || ticket.status}
        </span>
        {ticket.attack_type && (
          <span className="text-muted-foreground">• Type : {ticket.attack_type}</span>
        )}
        <span className="text-muted-foreground">• #{ticket.id}</span>
        <span className="text-muted-foreground">
          • {new Date(ticket.created_at).toLocaleString('fr-FR')}
        </span>
      </div>

      <div className="flex flex-wrap gap-2 pt-2">
        {/* N1 : Qualification */}
        {role === 'analyst_1' && ticket.status === 'new' && onQualify && (
          <>
            <button
              onClick={() => onQualify(ticket.id, true)}
              className="px-3 py-1 bg-red-600 hover:bg-red-700 text-white rounded text-sm"
            >
              Attaque confirmée
            </button>
            <button
              onClick={() => onQualify(ticket.id, false)}
              className="px-3 py-1 bg-gray-200 hover:bg-gray-300 rounded text-sm"
            >
              Faux positif
            </button>
          </>
        )}

        {/* N2 : Caractériser */}
        {role === 'analyst_2' && ticket.status === 'investigating' && onCharacterizeClick && (
          <button
            onClick={() => onCharacterizeClick(ticket)}
            className="px-3 py-1 bg-blue-600 hover:bg-blue-700 text-white rounded text-sm"
          >
            Caractériser
          </button>
        )}

        {/* N2 : Envoyer rapport (download) */}
        {role === 'analyst_2' && ticket.status === 'investigating' && (
          <button
            onClick={async () => {
              if (!window.confirm(`Télécharger le rapport du ticket #${ticket.id} ?`)) return;
              try {
                const token = localStorage.getItem('ddos-monitor-token');
                const res = await fetch(`/api/tickets/${ticket.id}/download-report`, {
                  headers: { 'Authorization': `Bearer ${token}` },
                });
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `Rapport_Incident_${ticket.id}.pdf`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                window.URL.revokeObjectURL(url);
              } catch (err) {
                alert(`❌ Erreur : ${err}`);
              }
            }}
            className="px-3 py-1 bg-purple-600 hover:bg-purple-700 text-white rounded text-sm"
          >
            📧 Envoyer rapport
          </button>
        )}

        {/* N3 : Bloquer IP */}
        {isN3 && ticket.status === 'investigating' && onBlockIp && (
          <button
            onClick={() => onBlockIp(ticket)}
            className="px-3 py-1 bg-orange-600 hover:bg-orange-700 text-white rounded text-sm"
          >
            🔒 Bloquer IP
          </button>
        )}

        {/* N3 : Clôturer */}
        {canClose && onClose && (
          <button
            onClick={() => onClose(ticket)}
            className="px-3 py-1 bg-green-700 hover:bg-green-800 text-white rounded text-sm"
          >
            ✅ Clôturer
          </button>
        )}

        {/* Admin : Résoudre */}
        {role === 'admin' && ticket.status === 'investigating' && onResolve && (
          <button
            onClick={() => onResolve(ticket.id)}
            className="px-3 py-1 bg-green-600 hover:bg-green-700 text-white rounded text-sm"
          >
            Résoudre
          </button>
        )}
      </div>
    </div>
  );
}
