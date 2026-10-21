import { useState } from 'react';

import { FeatureImportance } from './feature-importance';
import { Button } from '@/components/ui/button';
import { errorMessage } from '@/service/api.service';
import { iocService, type IOCCreate } from '@/service/ioc.service';
import type { Ticket } from '@/service/tickets.service';

interface Props {
  ticket: Ticket;
  onClose: () => void;
  onSuccess: () => void;
  onCharacterize: (ticketId: number, attackType: string) => Promise<void>;
}

export function CharacterizeModal({ ticket, onClose, onSuccess, onCharacterize }: Props) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [attackType, setAttackType] = useState(ticket.attack_type ?? 'Syn');

  const [form, setForm] = useState<IOCCreate>({
    source_ip: '',
    source_reputation: 'unknown',
    destination_ip: '',
    destination_port: 0,
    attack_type: ticket.attack_type ?? 'Syn',
    protocol: 'TCP',
    flows_count: 0,
    severity: (ticket.severity?.toUpperCase() as IOCCreate['severity']) ?? 'MEDIUM',
    confidence: 0,
    verdict: 'suspicious',
    investigation_notes: '',
  });

  const handleSubmit = async () => {
    setError(null);
    setLoading(true);
    try {
      // 1. Mettre à jour le ticket (attack_type)
      await onCharacterize(ticket.id, attackType);

      // 2. Créer l'IOC si un attack_id est associé
      if (ticket.attack_id && ticket.attack_id > 0) {
        await iocService.create(ticket.attack_id, { ...form, attack_type: attackType });
      }

      alert('✅ Caractérisation enregistrée');
      onSuccess();
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
      <div className="bg-card rounded-lg shadow-xl w-full max-w-3xl max-h-[90vh] overflow-y-auto">
        <div className="p-5 border-b flex justify-between items-center">
          <div>
            <h2 className="text-lg font-bold">Caractérisation — Ticket #{ticket.id}</h2>
            <p className="text-xs text-muted-foreground">{ticket.title}</p>
          </div>
          <button onClick={onClose} className="text-muted-foreground hover:text-foreground text-2xl leading-none">
            ×
          </button>
        </div>

        <div className="p-5 space-y-5">
          {/* Features importantes (ou globales si pas d'attaque liee) */}
          <div className="border rounded-lg p-4">
            <FeatureImportance attackId={ticket.attack_id ?? 0} topN={8} />
          </div>

          {/* Formulaire IOC */}
          <div className="border rounded-lg p-4 space-y-3">
            <h4 className="text-sm font-semibold">Indicateurs de compromission (IOC)</h4>

            <div className="grid grid-cols-2 gap-3">
              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Type d'attaque</span>
                <input
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={attackType}
                  onChange={(e) => setAttackType(e.target.value)}
                />
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Protocole</span>
                <select
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={form.protocol}
                  onChange={(e) => setForm({ ...form, protocol: e.target.value })}
                >
                  <option value="TCP">TCP</option>
                  <option value="UDP">UDP</option>
                  <option value="ICMP">ICMP</option>
                </select>
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">IP source</span>
                <input
                  className="w-full border rounded px-2 py-1 bg-background"
                  placeholder="192.168.20.1"
                  value={form.source_ip}
                  onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
                />
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Réputation</span>
                <select
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={form.source_reputation}
                  onChange={(e) =>
                    setForm({ ...form, source_reputation: e.target.value as IOCCreate['source_reputation'] })
                  }
                >
                  <option value="unknown">Inconnue</option>
                  <option value="suspicious">Suspecte</option>
                  <option value="malicious">Malveillante</option>
                </select>
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">IP destination</span>
                <input
                  className="w-full border rounded px-2 py-1 bg-background"
                  placeholder="192.168.20.135"
                  value={form.destination_ip}
                  onChange={(e) => setForm({ ...form, destination_ip: e.target.value })}
                />
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Port destination</span>
                <input
                  type="number"
                  className="w-full border rounded px-2 py-1 bg-background"
                  placeholder="8080"
                  value={form.destination_port || ''}
                  onChange={(e) => setForm({ ...form, destination_port: Number(e.target.value) })}
                />
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Sévérité</span>
                <select
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={form.severity}
                  onChange={(e) => setForm({ ...form, severity: e.target.value as IOCCreate['severity'] })}
                >
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Verdict</span>
                <select
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={form.verdict}
                  onChange={(e) => setForm({ ...form, verdict: e.target.value as IOCCreate['verdict'] })}
                >
                  <option value="true_positive">Vrai positif</option>
                  <option value="false_positive">Faux positif</option>
                  <option value="suspicious">Suspect</option>
                </select>
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Nombre de flux</span>
                <input
                  type="number"
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={form.flows_count || ''}
                  onChange={(e) => setForm({ ...form, flows_count: Number(e.target.value) })}
                />
              </label>

              <label className="text-sm space-y-1">
                <span className="text-muted-foreground">Confiance (%)</span>
                <input
                  type="number"
                  step="0.1"
                  className="w-full border rounded px-2 py-1 bg-background"
                  value={form.confidence || ''}
                  onChange={(e) => setForm({ ...form, confidence: Number(e.target.value) })}
                />
              </label>
            </div>

            <label className="text-sm space-y-1 block">
              <span className="text-muted-foreground">Notes d'investigation</span>
              <textarea
                className="w-full border rounded px-2 py-1 bg-background"
                rows={3}
                placeholder="Décrivez l'attaque, les IOCs observés..."
                value={form.investigation_notes}
                onChange={(e) => setForm({ ...form, investigation_notes: e.target.value })}
              />
            </label>
          </div>

          {error && (
            <div className="p-3 bg-red-100 text-red-800 rounded text-sm">{error}</div>
          )}
        </div>

        <div className="p-5 border-t flex justify-end gap-2">
          <Button variant="outline" onClick={onClose} disabled={loading}>
            Annuler
          </Button>
          <Button onClick={handleSubmit} disabled={loading}>
            {loading ? 'Enregistrement...' : 'Enregistrer la caractérisation'}
          </Button>
        </div>
      </div>
    </div>
  );
}
