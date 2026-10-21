import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ArrowDownUp, Gauge, Pause, Play, ShieldAlert, ShieldCheck, Wifi, CheckCircle2, AlertTriangle } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

import { EmptyState, PageHeader } from '@/components/shared/app-layout';
import { ChartTooltip } from '@/components/shared/chart-tooltip';
import { KpiCard } from '@/components/shared/kpi-card';
import { SourceFilter, TOUTES_SOURCES } from '@/components/shared/source-filter';
import { useTheme } from '@/components/shared/theme-provider';
import { useAuth } from '@/hooks/use-auth';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useWebSocket } from '@/hooks/use-websocket';
import { cn } from '@/lib/utils';
import { PROTOCOL_STYLES, formatBytes, formatNumber, formatTime, vizPalette } from '@/lib/viz';
import { fetchLiveStats, fetchPackets, fetchStatsHistory } from '@/service/monitoring.service';
import type { Packet } from '@/types';

const MAX_ROWS = 300;

interface PacketEvent {
  type: string;
  data: Packet[];
}

/**
 * Vérifie si un paquet est une attaque selon la prédiction du MODÈLE ML
 * envoyée par le backend (champ `is_attack` ou `attack_type`)
 * 
 * ⚠️ NE PAS utiliser de regex sur `info` — la détection doit venir du modèle.
 */
function isAttackPacket(packet: Packet): boolean {
  // Priorité 1 : le backend a explicitement marqué le paquet comme attaque
  if (typeof packet.is_attack === 'boolean') {
    return packet.is_attack;
  }

  // Priorité 2 : le backend a fourni un type d'attaque (autre que BENIGN)
  if (packet.attack_type && packet.attack_type !== 'BENIGN') {
    return true;
  }

  // Par défaut : considéré comme bénin
  return false;
}

export default function LivePage() {
  const queryClient = useQueryClient();
  const { theme } = useTheme();
  const palette = vizPalette(theme);
  const [streamed, setStreamed] = useState<Packet[]>([]);
  const [paused, setPaused] = useState(false);
  const [protocolFilter, setProtocolFilter] = useState('ALL');
  const [autoScroll, setAutoScroll] = useState(true);
  const [source, setSource] = useState(TOUTES_SOURCES);
  const [showAttackAlert, setShowAttackAlert] = useState(false);
  const [attackAlertTimeout, setAttackAlertTimeout] = useState<ReturnType<typeof setTimeout> | null>(null);
  const [wsAttack, setWsAttack] = useState<any>(null);

  // Écouter les alertes WebSocket pour synchroniser avec la bannière
  useWebSocket({
    channel: 'alerts',
    onMessage: (msg: any) => {
      if (msg.type === 'attack') {
        setWsAttack(msg.data);
      } else if (msg.type === 'attack_closed') {
        setWsAttack(null);
      }
    },
  });

  // NOUVEAU : Écouter le canal 'tickets' pour vider l'attaque dès que N3 clôture
  useWebSocket({
    channel: 'tickets',
    onMessage: (msg: any) => {
      if (msg.type === 'ticket_closed' || msg.type === 'ticket_resolved') {
        // Un ticket est clôturé -> on efface l'attaque IMMÉDIATEMENT
        setWsAttack(null);
        // Rafraîchir les stats pour synchroniser le bandeau
        queryClient.invalidateQueries({ queryKey: ['stats'] });
      }
    },
  });
  const bodyRef = useRef<HTMLDivElement>(null);

  const { data: initial } = useQuery({
    queryKey: ['packets-initial'],
    queryFn: () => fetchPackets(150),
    refetchOnMount: 'always',
  });

  const packets = useMemo(() => {
    const seen = new Set(streamed.map((packet) => packet.packet_no));
    const backlog = (initial ?? []).filter((packet) => !seen.has(packet.packet_no));
    return [...streamed, ...backlog].slice(0, MAX_ROWS);
  }, [streamed, initial]);

  const { data: stats } = useQuery({
    queryKey: ['live-stats', source],
    queryFn: () => fetchLiveStats(source === TOUTES_SOURCES ? undefined : source),
    refetchInterval: 1500,
    staleTime: 0,
  });

  const { data: history } = useQuery({
    queryKey: ['stats-history'],
    queryFn: () => fetchStatsHistory(60),
    refetchInterval: 3000,
    staleTime: 0,
  });

  const onMessage = useCallback(
    (message: PacketEvent) => {
      if (message.type !== 'packets' || paused) return;
      setStreamed((current) => [...message.data].reverse().concat(current).slice(0, MAX_ROWS));

      // Détection d'attaque basée sur la prédiction du MODÈLE (champ is_attack)
      const hasAttack = message.data.some((packet) => isAttackPacket(packet));
      if (hasAttack && stats?.system_status === 'ATTACK') {
        setShowAttackAlert(true);
        if (attackAlertTimeout) clearTimeout(attackAlertTimeout);
        const timeout = setTimeout(() => {
          setShowAttackAlert(false);
        }, 10000);
        setAttackAlertTimeout(timeout);
      }

      queryClient.invalidateQueries({ queryKey: ['live-stats'] });
      queryClient.invalidateQueries({ queryKey: ['stats-history'] });
    },
    [paused, queryClient, stats?.system_status, attackAlertTimeout]
  );

  const wsState = useWebSocket<PacketEvent>({ channel: 'packets', onMessage });

  useEffect(() => {
    if (autoScroll && !paused) bodyRef.current?.scrollTo({ top: 0 });
  }, [packets, autoScroll, paused]);

  const visible =
    protocolFilter === 'ALL' ? packets : packets.filter((p) => p.protocol === protocolFilter);

  const throughput = (history ?? []).map((row) => ({
    time: formatTime(row.timestamp),
    'Paquets/s': Math.round(row.packets_per_second),
    'Ko/s': Math.round(row.bytes_per_second / 1024),
  }));
  const { user } = useAuth();
  const isActiveAttack = !!wsAttack || stats?.system_status === 'ATTACK';
  const hasOpenIncident = stats?.system_status === 'INCIDENT_OPEN' || (stats?.tickets_open ?? 0) > 0;
  const underAttack = isActiveAttack || hasOpenIncident;
  const alertLevel = isActiveAttack ? 'red' : hasOpenIncident ? 'orange' : 'green';

  // NOUVEAU : Si plus aucun ticket ouvert, vider l'attaque en cours
  useEffect(() => {
    if ((stats?.tickets_open ?? 0) === 0 && stats?.system_status === 'NORMAL') {
      setWsAttack(null);
    }
  }, [stats?.tickets_open, stats?.system_status]);
  const attackerIp = wsAttack?.source_ip || stats?.last_attack?.source_ip || 'Détectée';
  const attackType = wsAttack?.attack_type || stats?.last_attack?.attack_type || 'DDoS';
  const attackId = wsAttack?.id ?? stats?.last_attack?.id ?? null;

  return (
    <div className="min-w-0">
      {/* ============================================ */}
      {/* BANNIÈRE D'ALERTE ATTAQUE (GROS ET ROUGE) - FIXE */}
      {/* ============================================ */}
      {showAttackAlert && underAttack && (
        <div className="fixed top-20 left-0 right-0 z-50 mx-auto max-w-4xl px-4 animate-in slide-in-from-top-5 duration-500">
          <div className={`border-4 ${alertLevel === 'red' ? 'border-red-600 bg-red-50 dark:bg-red-950/90' : 'border-orange-500 bg-orange-50 dark:bg-orange-950/90'} shadow-2xl rounded-2xl p-6`}>
            <div className="flex flex-col items-center justify-center text-center">
              <AlertTriangle className="h-16 w-16 text-red-600 animate-pulse mb-2" />
              <div className="text-4xl font-extrabold text-red-600 dark:text-red-400 mb-2 uppercase tracking-wider">
                ⚠️ ATTAQUE DÉTECTÉE ! ⚠️
              </div>
              <div className="text-2xl font-bold text-red-500 dark:text-red-300 mb-1">
                Type : <span className="underline decoration-wavy">{attackType}</span>
              </div>
              <div className="text-xl font-bold text-red-500 dark:text-red-300">
                Source IP : <span className="font-extrabold text-red-700 dark:text-red-200 bg-red-100 dark:bg-red-800 px-3 py-1 rounded">
                  {attackerIp}
                </span>
              </div>
              <div className="text-sm text-red-400 dark:text-red-300 mt-2">
                {isActiveAttack
                  ? '🔴 Alerte critique - Action recommandée immédiate'
                  : '🟠 Incident non clôturé — Analyste N3 doit bloquer et clôturer'}
              </div>
            </div>
          </div>
        </div>
      )}

      <PageHeader
        title="Surveillance"
        subtitle="Paquets circulant sur le reseau, captures en continu"
        icon={Activity}
        actions={
          <>
            <SourceFilter value={source} onChange={setSource} />
            <span
              className={cn(
                'hidden sm:inline-flex items-center gap-1.5 text-[11px] rounded-full border px-2 py-1',
                wsState === 'open'
                  ? 'text-emerald-600 dark:text-emerald-400 border-emerald-500/30 bg-emerald-500/10'
                  : 'text-muted-foreground'
              )}
            >
              <Wifi className="w-3 h-3" aria-hidden />
              {wsState === 'open' ? 'Connecte' : wsState === 'connecting' ? 'Connexion…' : 'Hors ligne'}
            </span>
            <Button variant="outline" size="sm" onClick={() => setPaused((p) => !p)}>
              {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
              {paused ? 'Reprendre' : 'Suspendre'}
            </Button>
          </>
        }
      />

      <div className="p-4 md:p-6 space-y-6 max-w-[1600px]">

        {/* ============================================ */}
        {/* BANNIÈRE ÉTAT SYSTÈME - ATTAQUE OU NORMAL */}
        {/* ============================================ */}
        {underAttack ? (
          <div className="bg-red-700 dark:bg-red-800 text-white border-4 border-red-500 rounded-2xl p-6 shadow-2xl animate-pulse flex items-center justify-between">
            <div className="flex items-center gap-6">
              <ShieldAlert className="w-20 h-20 text-yellow-300 shrink-0 animate-bounce" />
              <div>
                <h1 className="text-3xl md:text-5xl font-black uppercase tracking-wider text-white drop-shadow-lg">
                  ⚠️ ATTAQUE DE TYPE <span className="underline decoration-yellow-400 decoration-4">{attackType}</span> DETECTEE !
                </h1>
                <p className="text-xl md:text-3xl font-extrabold text-red-100 mt-3">
                  🎯 IP DE L'ATTAQUANT :{' '}
                  <span className="bg-black text-yellow-300 px-6 py-2 rounded-lg text-2xl md:text-4xl font-mono border-4 border-yellow-400 shadow-inner shadow-yellow-500/50">
                    {attackerIp}
                                 </span>
                </p>
                <p className="text-sm text-red-200 mt-2 font-semibold">
                  ⚡ Alerte critique - Action immédiate recommandée
                </p>

              {/* Bouton Notifier N2 (visible pour N1 et admin) */}
              {(user?.role === 'analyst_1' || user?.role === 'admin') && (
                <button
                  onClick={async () => {
                    if (!window.confirm(`Notifier l'Analyste N2 pour l'attaque ${attackType} depuis ${attackerIp} ?`)) return;
                    try {
                      const token = localStorage.getItem('ddos-monitor-token');
                      const res = await fetch('/api/tickets', {
                        method: 'POST',
                        headers: {
                          'Authorization': `Bearer ${token}`,
                          'Content-Type': 'application/json',
                        },
                        body: JSON.stringify({
                          title: `Attaque ${attackType} - ${attackerIp}`,
                          description: `Attaque ${attackType} detectee en temps reel depuis ${attackerIp}`,
                          severity: 'critical',
                          status: 'investigating',
                          attack_type: attackType,
                          attack_id: attackId,
                        }),
                      });
                      if (!res.ok) throw new Error(`HTTP ${res.status}`);
                      const data = await res.json();
                      alert(`✅ Ticket #${data.id} cree et notifie a N2`);
                    } catch (err) {
                      alert(`❌ Erreur : ${err}`);
                    }
                  }}
                  className="mt-4 px-6 py-3 bg-blue-600 hover:bg-blue-700 text-white font-bold rounded-lg shadow-lg border-2 border-white/30"
                >
                  📨 NOTIFIER ANALYSTE N2
                </button>
              )}
            </div>
          </div>
        </div>
        ) : (
          <div className="bg-emerald-600 dark:bg-emerald-700 text-white border-4 border-emerald-400 rounded-2xl p-6 shadow-xl flex items-center gap-5">
            <CheckCircle2 className="w-12 h-12 text-emerald-200 shrink-0" />
            <div>
              <h1 className="text-3xl font-black uppercase tracking-wide">
                ✅ SYSTEME NORMAL
              </h1>
              <p className="text-sm text-emerald-100 font-medium">
                Aucune attaque active. Trafic réseau sous surveillance continue.
              </p>
            </div>
          </div>
        )}

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <KpiCard
            label="Etat du systeme"
            value={underAttack ? 'Attaque' : 'Normal'}
            sub={
              underAttack
                ? `${stats?.tickets_open ?? stats?.active_attacks ?? 0} alerte(s) active(s)`
                : 'Aucune attaque active'
            }
            icon={underAttack ? ShieldAlert : ShieldCheck}
            tone={underAttack ? 'danger' : 'success'}
          />
          <KpiCard
            label="Debit paquets"
            value={`${formatNumber(stats?.packets_per_second ?? 0)}/s`}
            sub={`${formatBytes(stats?.bytes_per_second ?? 0)}/s`}
            icon={Gauge}
          />
          <KpiCard
            label="Flux analyses"
            value={formatNumber(stats?.total_flows ?? 0)}
            sub={`${formatNumber(stats?.benign_flows ?? 0)} legitimes`}
            icon={ArrowDownUp}
          />
          <KpiCard
            label="Flux malveillants"
            value={formatNumber(stats?.total_attacks ?? 0)}
            sub={
              stats?.last_attack
                ? `Derniere : ${stats.last_attack.attack_type}`
                : 'Aucune detection'
            }
            icon={ShieldAlert}
            tone={(stats?.total_attacks ?? 0) > 0 ? 'danger' : 'default'}
          />
        </div>
        {/* Ratio Upload / Download */}
        <div className="rounded-xl border bg-card p-5 space-y-3">
          <h2 className="text-sm font-semibold">Ratio Upload / Download</h2>
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <span className="text-3xl text-blue-600">↑</span>
              <div>
                <p className="text-xs text-muted-foreground">Upload</p>
                <p className="text-lg font-bold">
                  {formatBytes(stats?.bytes_uploaded ?? 0)}
                </p>
              </div>
            </div>
            <div className="text-2xl font-bold text-muted-foreground">:</div>
            <div className="flex items-center gap-2">
              <span className="text-3xl text-green-600">↓</span>
              <div>
                <p className="text-xs text-muted-foreground">Download</p>
                <p className="text-lg font-bold">
                  {formatBytes(stats?.bytes_downloaded ?? 0)}
                </p>
              </div>
            </div>
          </div>
          <div className="pt-2 border-t">
            <p className="text-xs text-muted-foreground">Ratio</p>
            <p className={cn(
              "text-lg font-bold",
              (stats?.ratio_up_down ?? 1) > 5 ? "text-red-600" : "text-foreground"
            )}>
              {(stats?.ratio_up_down ?? 0).toFixed(2)} : 1
              {(stats?.ratio_up_down ?? 1) > 5 && " ⚠️ Suspect"}
            </p>
          </div>
        </div>
        <div className="rounded-xl border bg-card p-5 space-y-3">
          <div>
            <h2 className="text-sm font-semibold">Debit reseau</h2>
            <p className="text-xs text-muted-foreground">
              Paquets par seconde et kilo-octets par seconde, releves a chaque cycle d’analyse
            </p>
          </div>
          {throughput.length > 1 ? (
            <ResponsiveContainer width="100%" height={220}>
              <AreaChart data={throughput} margin={{ top: 5, right: 8, bottom: 0, left: 0 }}>
                <defs>
                  <linearGradient id="pps" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={palette.benign} stopOpacity={0.28} />
                    <stop offset="100%" stopColor={palette.benign} stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="bps" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={palette.secondary} stopOpacity={0.28} />
                    <stop offset="100%" stopColor={palette.secondary} stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke={palette.grid} vertical={false} />
                <XAxis
                  dataKey="time"
                  tick={{ fill: palette.muted, fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  minTickGap={30}
                />
                <YAxis
                  tick={{ fill: palette.muted, fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  width={45}
                />
                <Tooltip
                  content={<ChartTooltip valueFormatter={(v) => formatNumber(v)} />}
                  cursor={{ stroke: palette.axis, strokeWidth: 1 }}
                />
                <Legend wrapperStyle={{ fontSize: 11, paddingTop: 8 }} />
                <Area
                  isAnimationActive={false}
                  type="monotone"
                  dataKey="Paquets/s"
                  stroke={palette.benign}
                  strokeWidth={2}
                  fill="url(#pps)"
                />
                <Area
                  isAnimationActive={false}
                  type="monotone"
                  dataKey="Ko/s"
                  stroke={palette.secondary}
                  strokeWidth={2}
                  fill="url(#bps)"
                />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState
              message="Pas encore assez de releves"
              hint="Le graphique se remplit a chaque cycle d’analyse."
            />
          )}
        </div>

        <div className="rounded-xl border bg-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-b">
            <div>
              <h2 className="text-sm font-semibold">Paquets en temps reel</h2>
              <p className="text-xs text-muted-foreground">
                {visible.length} paquet(s) affiche(s){paused && ' · flux suspendu'}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Select value={protocolFilter} onValueChange={setProtocolFilter}>
                <SelectTrigger className="h-8 w-[130px] text-xs">
                  <SelectValue placeholder="Protocole" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ALL">Tous protocoles</SelectItem>
                  <SelectItem value="TCP">TCP</SelectItem>
                  <SelectItem value="UDP">UDP</SelectItem>
                  <SelectItem value="ICMP">ICMP</SelectItem>
                </SelectContent>
              </Select>
              <Button
                variant={autoScroll ? 'secondary' : 'outline'}
                size="sm"
                className="h-8 text-xs"
                onClick={() => setAutoScroll((value) => !value)}
              >
                Defilement auto
              </Button>
            </div>
          </div>

          <div ref={bodyRef} className="max-h-[520px] overflow-auto">
            {visible.length === 0 ? (
              <EmptyState
                message="Aucun paquet capture"
                hint="Verifiez que la boucle de capture est demarree (Administration)."
              />
            ) : (
              <Table>
                <TableHeader className="sticky top-0 bg-card z-10">
                  <TableRow>
                    <TableHead className="w-16">N°</TableHead>
                    <TableHead className="w-20">Temps</TableHead>
                    <TableHead>Source</TableHead>
                    <TableHead>Destination</TableHead>
                    <TableHead className="w-20">Protocole</TableHead>
                    <TableHead className="w-20 text-right">Longueur</TableHead>
                    <TableHead>Information</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visible.map((packet, index) => {
                    // ✅ Utilise la prédiction du MODÈLE ML (champ is_attack)
                    const risky = isAttackPacket(packet);
                    return (
                      <TableRow
                        key={`${packet.packet_no}-${index}`}
                        className={cn(
                          'text-xs',
                          risky && 'bg-red-500/20 dark:bg-red-950/40 font-bold border-l-4 border-red-500'
                        )}
                      >
                        <TableCell className="font-mono text-muted-foreground tabular-nums">
                          {packet.packet_no}
                        </TableCell>
                        <TableCell className="font-mono text-muted-foreground tabular-nums">
                          {packet.time.toFixed(2)}
                        </TableCell>
                        <TableCell className={cn(
                          'font-mono',
                          risky && 'text-red-600 dark:text-red-400 font-extrabold text-base bg-red-100 dark:bg-red-900/50 px-2 py-1 rounded-md'
                        )}>
                          {risky && '🔴 '}{packet.src_ip}
                        </TableCell>
                        <TableCell className="font-mono">{packet.dst_ip}</TableCell>
                        <TableCell
                          className={cn(
                            'font-mono font-medium',
                            PROTOCOL_STYLES[packet.protocol] ?? 'text-muted-foreground'
                          )}
                        >
                          {packet.protocol}
                        </TableCell>
                        <TableCell className="font-mono text-right tabular-nums">
                          {packet.length}
                        </TableCell>
                        <TableCell
                          className={cn(
                            'font-mono max-w-[420px] truncate',
                            risky ? 'text-red-500 font-black' : 'text-muted-foreground'
                          )}
                          title={packet.info}
                        >
                          {risky && packet.attack_type && (
                            <span className="inline-block bg-red-600 text-white text-[10px] font-bold px-2 py-0.5 rounded mr-2 uppercase">
                              🚨 {packet.attack_type}
                            </span>
                          )}
                          {packet.info}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
