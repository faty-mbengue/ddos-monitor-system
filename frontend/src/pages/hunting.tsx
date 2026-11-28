import { useQuery } from '@tanstack/react-query';
import { History } from 'lucide-react';

import { PageHeader } from '@/components/shared/app-layout';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { fetchAttacks } from '@/service/monitoring.service';

/**
 * Page Historique des attaques
 * Affiche la liste de toutes les attaques stockées en base de données.
 */
export default function HistoryPage() {
  const { data: result } = useQuery({
    queryKey: ['hunting'],
    queryFn: () => fetchAttacks({ limit: 100 }), // On passe à 100 pour avoir plus d'historique
    refetchInterval: 15000,
  });

  const attacks = result?.items ?? [];

  return (
    <div className="p-6 space-y-6">
      <PageHeader
        title="Historique des attaques"
        subtitle="Historique complet des menaces détectées par le système"
        icon={History}
      />

      {/* Dernieres attaques */}
      <div className="rounded-lg border bg-card">
        <div className="p-4 border-b">
          <h2 className="font-semibold">Journal des attaques</h2>
          <p className="text-sm text-muted-foreground">
            Toutes les attaques interceptées et enregistrées par le modèle XGBoost.
          </p>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Date</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Source</TableHead>
              <TableHead>Cible</TableHead>
              <TableHead>Flux</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {attacks?.map((a) => (
              <TableRow key={a.id}>
                <TableCell className="text-xs">
                  {new Date(a.timestamp).toLocaleString('fr-FR')}
                </TableCell>
                <TableCell>
                  <Badge variant="outline">{a.attack_type}</Badge>
                </TableCell>
                <TableCell className="font-mono text-xs">{a.source_ip}</TableCell>
                <TableCell className="font-mono text-xs">{a.destination_ip}</TableCell>
                <TableCell>{a.flows_count}</TableCell>
              </TableRow>
            ))}
            {attacks.length === 0 && (
              <TableRow>
                <TableCell colSpan={5} className="text-center py-4 text-muted-foreground">
                  Aucune attaque enregistrée pour le moment.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
