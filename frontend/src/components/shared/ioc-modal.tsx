import { useState } from 'react';

import { Button } from '@/components/ui/button';
import { iocService, type IOCCreate } from '@/service/ioc.service';
import type { Attack } from '@/types';
import { FeatureImportance } from './feature-importance';
interface Props {
  attack: Attack;
  onClose: () => void;
  onSuccess: () => void;
}

export function IOCModal({ attack, onClose, onSuccess }: Props) {
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState<IOCCreate>({
    source_ip: attack.source_ip,
    source_reputation: 'unknown',
    destination_ip: attack.destination_ip,
    destination_port: 0,
    attack_type: attack.attack_type,
    protocol: 'TCP',
    flows_count: attack.flows_count,
    severity: attack.severity as IOCCreate['severity'],
    confidence: attack.avg_confidence,
    verdict: 'suspicious',
    investigation_notes: '',
  });

  const handleSubmit = async () => {
    setLoading(true);
    try {
      await iocService.create(attack.id, form);
      alert('✅ Caractérisation IOC enregistrée');
      onSuccess();
      onClose();
    } catch (err) {
      alert(`❌ Erreur : ${err}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
      <div className="bg-card rounded-lg p-6 w-full max-w-2xl max-h-[90vh] overflow-y-auto">
        <h2 className="text-xl font-bold mb-4">
          Caractérisation IOC — Incident #{attack.id}
        </h2>

        <div className="space-y-4">
          {/* Source */}
          <fieldset className="border rounded p-3">
            <legend className="text-sm font-semibold">Source</legend>
            <div className="grid grid-cols-2 gap-2 mt-2">
              <label className="text-sm">
                IP source
                <input
                  className="w-full border rounded px-2 py-1"
                  value={form.source_ip}
                  onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
                />
              </label>
              <label className="text-sm">
                Réputation
                <select
                  className="w-full border rounded px-2 py-1"
                  value={form.source_reputation}
                  onChange={(e) =>
                    setForm({ ...form, source_reputation: e.target.value as any })
                  }
                >
                  <option value="unknown">Inconnue</option>
                  <option value="suspicious">Suspecte</option>
                  <option value="malicious">Malveillante</option>
                </select>
              </label>
            </div>
          </fieldset>

          {/* Classification */}
          <fieldset className="border rounded p-3">
            <legend className="text-sm font-semibold">Classification</legend>
            <div className="grid grid-cols-2 gap-2 mt-2">
              <label className="text-sm">
                Verdict
                <select
                  className="w-full border rounded px-2 py-1"
                  value={form.verdict}
                  onChange={(e) => setForm({ ...form, verdict: e.target.value as any })}
                >
                  <option value="true_positive">Vrai positif</option>
                  <option value="false_positive">Faux positif</option>
                  <option value="suspicious">Suspect</option>
                </select>
              </label>
              <label className="text-sm">
                Sévérité
                <select
                  className="w-full border rounded px-2 py-1"
                  value={form.severity}
                  onChange={(e) => setForm({ ...form, severity: e.target.value as any })}
                >
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
              </label>
            </div>
          </fieldset>

<fieldset className="border rounded p-3">
  <legend className="text-sm font-semibold">
    Features importantes pour cette attaque
  </legend>
  <FeatureImportance attackId={attack.id} topN={10} />
</fieldset>

          {/* Notes */}
          <fieldset className="border rounded p-3">
            <legend className="text-sm font-semibold">Notes d'investigation</legend>
            <textarea
              className="w-full border rounded px-2 py-1 mt-2"
              rows={4}
              value={form.investigation_notes}
              onChange={(e) =>
                setForm({ ...form, investigation_notes: e.target.value })
              }
              placeholder="Décrivez l'attaque, les IOCs observés, les actions menées..."
            />
          </fieldset>
        </div>

        <div className="flex justify-end gap-2 mt-6">
          <Button variant="outline" onClick={onClose} disabled={loading}>
            Annuler
          </Button>
          <Button onClick={handleSubmit} disabled={loading}>
            {loading ? 'Enregistrement...' : 'Enregistrer IOC'}
          </Button>
        </div>
      </div>
    </div>
  );
}
