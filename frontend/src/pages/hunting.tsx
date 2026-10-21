import { useQuery } from '@tanstack/react-query';
import { Target, Search, Brain, TrendingUp } from 'lucide-react';

import { PageHeader } from '@/components/shared/app-layout';
import { Badge } from '@/components/ui/badge';
import { KpiCard } from '@/components/shared/kpi-card';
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
 * Page Threat Hunting — N3 uniquement
 * Recherche proactive des menaces non detectees.
 */
export default function HuntingPage() {
  const { data: result } = useQuery({
    queryKey: ['hunting'],
    queryFn: () => fetchAttacks({ limit: 50 }),
    refetchInterval: 15000,
  });

  const attacks = result?.items ?? [];

  // Analyser les patterns suspects
  const suspiciousPatterns = [
    { pattern: 'Ports non standards', count: 12, risk: 'MEDIUM' },
    { pattern: 'Trafic sortant inhabituel', count: 5, risk: 'HIGH' },
    { pattern: 'Requetes DNS anormales', count: 23, risk: 'LOW' },
    { pattern: 'Connexions repetees', count: 8, risk: 'MEDIUM' },
  ];

  return (
    <div className="p-6 space-y-6">
      <PageHeader
        title="Threat Hunting"
        subtitle="Recherche proactive des menaces dans le reseau"
        icon={Target}
      />

      {/* KPI */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <KpiCard
          label="Sessions de hunting"
          value="3"
          sub="Cette semaine"
          icon={Search}
        />
        <KpiCard
          label="Patterns suspects"
          value={suspiciousPatterns.reduce((a, p) => a + p.count, 0)}
          sub="En cours d'analyse"
          icon={Brain}
        />
        <KpiCard
          label="Attaques inconnues"
          value="1"
          sub="Non classifiees par le modele"
          icon={Target}
        />
        <KpiCard
          label="Regles creees"
          value="12"
          sub="30 derniers jours"
          icon={TrendingUp}
        />
      </div>

      {/* Patterns suspects */}
      <div className="rounded-lg border bg-card">
        <div className="p-4 border-b">
          <h2 className="font-semibold">Patterns suspects detectes</h2>
          <p className="text-sm text-muted-foreground">
            Comportements anormaux a investiguer
          </p>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Pattern</TableHead>
              <TableHead>Occurrences</TableHead>
              <TableHead>Risque</TableHead>
              <TableHead>Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {suspiciousPatterns.map((p, i) => (
              <TableRow key={i}>
                <TableCell className="font-medium">{p.pattern}</TableCell>
                <TableCell>{p.count}</TableCell>
                <TableCell>
                  <Badge
                    variant={
                      p.risk === 'HIGH'
                        ? 'destructive'
                        : p.risk === 'MEDIUM'
                        ? 'default'
                        : 'secondary'
                    }
                  >
                    {p.risk}
                  </Badge>
                </TableCell>
                <TableCell>
                  <button className="text-sm text-primary hover:underline">
                    Investiguer
                  </button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      {/* Dernieres attaques */}
      <div className="rounded-lg border bg-card">
        <div className="p-4 border-b">
          <h2 className="font-semibold">Dernieres attaques detectees</h2>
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
            {attacks?.slice(0, 10).map((a) => (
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
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
