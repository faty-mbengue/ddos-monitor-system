import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search, Shield, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { useState } from 'react';

import { PageHeader } from '@/components/shared/app-layout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { errorMessage } from '@/service/api.service';
import { useAuth } from '@/hooks/use-auth';
import {
  blockIp,
  fetchAttacks,
  mitigateAttack,
} from '@/service/monitoring.service';
import { ticketsService } from '@/service/tickets.service';
import type { Attack } from '@/types';

/**
 * Page Investigations — N2/N3
 * Analyse approfondie des incidents escalades.
 */
export default function InvestigationsPage() {
  const [selectedAttack, setSelectedAttack] = useState<Attack | null>(null);
  const queryClient = useQueryClient();
  const { user } = useAuth();

  const role = user?.role ?? '';
  const isN1 = role === 'analyst_1';
  const isN2 = role === 'analyst_2';
  const isN3 = role === 'analyst_3';
  const isAdmin = role === 'admin';

  const { data: result, isLoading } = useQuery({
    queryKey: ['investigations'],
    queryFn: () => fetchAttacks({ limit: 100 }),
    refetchInterval: 10000,
  });

  const attacks = result?.items ?? [];

  // ── Bloquer l'IP source ─────────────────────────────────────
  const blockMutation = useMutation({
    mutationFn: (attack: Attack) =>
      blockIp(
        attack.source_ip,
        `Bloquee depuis Investigations — ${attack.attack_type} (${new Date(
          attack.timestamp
        ).toLocaleString('fr-FR')})`
      ),
    onSuccess: (_data, attack) => {
      alert(`IP ${attack.source_ip} bloquee avec succes`);
      queryClient.invalidateQueries({ queryKey: ['investigations'] });
      setSelectedAttack(null);
    },
    onError: (err) => alert(`Erreur : ${errorMessage(err)}`),
  });

  // ── Cloturer l'incident ─────────────────────────────────────
  const closeMutation = useMutation({
    mutationFn: (attack: Attack) => mitigateAttack(attack.id),
    onSuccess: (_data, attack) => {
      alert(`Incident #${attack.id} cloture`);
      queryClient.invalidateQueries({ queryKey: ['investigations'] });
      setSelectedAttack(null);
    },
    onError: (err) => alert(`Erreur : ${errorMessage(err)}`),
  });

  // ── Escalader au N3 (creation d'un ticket prioritaire) ──────
  const escalateMutation = useMutation({
    mutationFn: (attack: Attack) =>
      ticketsService.create({
        title: `Escalade N3 — ${attack.attack_type} depuis ${attack.source_ip}`,
        description:
          `Attaque detectee le ${new Date(attack.timestamp).toLocaleString('fr-FR')}\n` +
          `Flux : ${attack.flows_count}\n` +
          `Confiance : ${attack.avg_confidence.toFixed(1)}%`,
        severity: 'critical',
        status: 'investigating',
      }),
    onSuccess: (_data, attack) => {
      alert(`Incident #${attack.id} escalade au N3`);
      setSelectedAttack(null);
    },
    onError: (err) => alert(`Erreur : ${errorMessage(err)}`),
  });

  return (
    <div className="p-6 space-y-6">
      <PageHeader
        title="Investigations"
        subtitle="Analyse approfondie des incidents escalades"
        icon={Search}
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Liste des incidents */}
        <div className="lg:col-span-2 rounded-lg border bg-card">
          <div className="p-4 border-b">
            <h2 className="font-semibold">Incidents a investiguer</h2>
            <p className="text-sm text-muted-foreground">
              {attacks?.length ?? 0} incidents disponibles
            </p>
          </div>

          {isLoading ? (
            <div className="p-8 text-center text-muted-foreground">Chargement...</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Date</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead>Flux</TableHead>
                  <TableHead>Confiance</TableHead>
                  <TableHead>Severite</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {attacks?.slice(0, 20).map((attack) => (
                  <TableRow
                    key={attack.id}
                    className={`cursor-pointer hover:bg-muted/50 ${
                      selectedAttack?.id === attack.id ? 'bg-muted' : ''
                    }`}
                    onClick={() => setSelectedAttack(attack)}
                  >
                    <TableCell className="text-xs">
                      {new Date(attack.timestamp).toLocaleString('fr-FR')}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline">{attack.attack_type}</Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {attack.source_ip}
                    </TableCell>
                    <TableCell>{attack.flows_count}</TableCell>
                    <TableCell>{attack.avg_confidence.toFixed(1)}%</TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          attack.severity === 'CRITICAL'
                            ? 'destructive'
                            : attack.severity === 'HIGH'
                            ? 'default'
                            : 'secondary'
                        }
                      >
                        {attack.severity}
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>

        {/* Panneau de detail */}
        <div className="rounded-lg border bg-card p-4">
          <h2 className="font-semibold mb-4">Detail de l'incident</h2>
          {selectedAttack ? (
            <div className="space-y-3 text-sm">
              <div>
                <span className="text-muted-foreground">Type :</span>{' '}
                <span className="font-medium">{selectedAttack.attack_type}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Source :</span>{' '}
                <span className="font-mono">{selectedAttack.source_ip}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Cible :</span>{' '}
                <span className="font-mono">{selectedAttack.destination_ip}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Flux :</span>{' '}
                <span>{selectedAttack.flows_count}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Confiance :</span>{' '}
                <span>{selectedAttack.avg_confidence.toFixed(1)}%</span>
              </div>
              <div>
                <span className="text-muted-foreground">Severite :</span>{' '}
                <Badge>{selectedAttack.severity}</Badge>
              </div>

              <div className="pt-3 border-t space-y-2">
                {/* Bloquer IP — N3 et Admin UNIQUEMENT */}
                {(isN3 || isAdmin) && (
                  <Button
                    className="w-full"
                    size="sm"
                    onClick={() => blockMutation.mutate(selectedAttack)}
                    disabled={blockMutation.isPending}
                  >
                    <Shield className="w-4 h-4 mr-2" />
                    {blockMutation.isPending ? 'Blocage...' : "Bloquer l'IP source"}
                  </Button>
                )}

                {/* Cloturer — N3 et Admin UNIQUEMENT */}
                {(isN3 || isAdmin) && (
                  <Button
                    className="w-full"
                    size="sm"
                    variant="outline"
                    onClick={() => closeMutation.mutate(selectedAttack)}
                    disabled={closeMutation.isPending}
                  >
                    <CheckCircle2 className="w-4 h-4 mr-2" />
                    {closeMutation.isPending ? 'Cloture...' : "Cloturer l'incident"}
                  </Button>
                )}

                {/* Escalader au N3 — N1 et N2 UNIQUEMENT */}
                {(isN1 || isN2) && (
                  <Button
                    className="w-full"
                    size="sm"
                    variant="ghost"
                    onClick={() => escalateMutation.mutate(selectedAttack)}
                    disabled={escalateMutation.isPending}
                  >
                    <AlertTriangle className="w-4 h-4 mr-2" />
                    {escalateMutation.isPending ? 'Escalade...' : 'Escalader au N3'}
                  </Button>
                )}

                {/* Message informatif pour N3 */}
                {isN3 && (
                  <p className="text-xs text-muted-foreground text-center pt-2">
                    Niveau maximal — decision finale (blocage, cloture)
                  </p>
                )}
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">
              Selectionnez un incident pour voir les details
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
