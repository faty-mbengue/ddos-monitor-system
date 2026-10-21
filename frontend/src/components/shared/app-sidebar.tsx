import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  BarChart2,
  Brain,
  FileSearch,
  Gauge,
  LogOut,
  Search,
  Target,
  ShieldCheck,
  Users,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { NavLink } from 'react-router-dom';

import { ModeToggle } from '@/components/shared/theme-toogle';
import { Button } from '@/components/ui/button';
import { useAuth } from '@/hooks/use-auth';
import { cn } from '@/lib/utils';
import { fetchSystemStatus } from '@/service/monitoring.service';

/** Une entree de navigation de la barre laterale. */
export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  hint: string;
  /** Roles autorises a voir cette entree. Si absent, visible par tous. */
  /** @deprecated Utiliser roles a la place. */
  roles?: string[];
  adminOnly?: boolean;
}

/** Les entrees de navigation, filtrees par role a l'affichage. */
export const NAV_ITEMS: NavItem[] = [
  // ── Tous les roles (admin, N1, N2, N3, viewer) ─────────────────────────
  { to: '/dashboard', label: 'Tableau de bord', icon: Gauge, hint: 'Indicateurs cles',
    roles: ['admin', 'analyst_1', 'analyst_2', 'analyst_3', 'viewer'] },

  { to: '/metrics', label: 'Performance IA', icon: BarChart2, hint: 'Performances du modele',
    roles: ['admin', 'analyst_1', 'analyst_2', 'analyst_3', 'viewer'] },

  // ── ADMIN uniquement ───────────────────────────────────────────────────
  { to: '/admin', label: 'Administration', icon: Users, hint: 'Gestion du systeme',
    roles: ['admin'] },

  // ── N1, N2, N3 ─────────────────────────────────────────────────────────
  { to: '/live', label: 'Surveillance', icon: Activity, hint: 'Trafic en temps reel',
    roles: ['analyst_1', 'analyst_2', 'analyst_3'] },

  // /incidents : N1 (Alertes a qualifier), N2 (Investigations - cartes), N3 (Supervision)
  { to: '/incidents', label: 'Alertes', icon: AlertTriangle, hint: 'Tickets a traiter',
    roles: ['analyst_1', 'analyst_2', 'analyst_3'] },

  { to: '/predictions', label: 'Detections', icon: Brain, hint: 'Classification des flux',
    roles: ['analyst_1', 'analyst_2', 'analyst_3'] },

  // Analyse fichier : N1 uniquement
  { to: '/analyze', label: 'Analyse fichier', icon: FileSearch, hint: 'Rejouer un PCAP ou un CSV',
    roles: ['analyst_1'] },

  // Investigations detaillees : N3 uniquement
  { to: '/investigations', label: 'Investigations', icon: Search, hint: 'Analyse approfondie',
    roles: ['analyst_3'] },

  // Threat Hunting : N3 uniquement
  { to: '/hunting', label: 'Threat Hunting', icon: Target, hint: 'Recherche proactive',
    roles: ['analyst_3'] },
];

/** Libelles lisibles des roles. */
const ROLE_LABELS: Record<string, string> = {
  admin: 'Administrateur',
  analyst_1: 'Analyste N1 (Triage)',
  analyst_2: 'Analyste N2 (Investigation)',
  analyst: 'Analyste',
  viewer: 'Lecture seule',
};

export function AppSidebar() {
  const { user, logout } = useAuth();
  const role: string = user?.role ?? 'viewer';

  // Indicateur LED : etat reel du pipeline, rafraichi toutes les 10 s
  const { data: status } = useQuery({
    queryKey: ['system-status'],
    queryFn: fetchSystemStatus,
    refetchInterval: 10000,
  });

  // Filtre les items selon le role
  const visibleItems = NAV_ITEMS.filter((item) => {
    if (!item.roles) return true;
    return item.roles.includes(role);
  });

  // Renomme dynamiquement "Alertes" selon le role
  const itemsAffiches = visibleItems.map((item) => {
    if (item.to === '/incidents') {
      if (role === 'analyst_1') return { ...item, label: 'Alertes a qualifier', icon: AlertTriangle };
      if (role === 'analyst_2') return { ...item, label: 'Investigations', icon: Search };
      if (role === 'analyst_3') return { ...item, label: 'Supervision incidents', icon: AlertTriangle };
    }
    return item;
  });

  const running = status?.pipeline_running ?? false;
  const captureBackend = status?.capture.backend;

  return (
    <aside className="hidden md:flex sticky top-0 h-screen w-60 shrink-0 flex-col border-r bg-sidebar text-sidebar-foreground">
      {/* En-tete */}
      <div className="flex items-center gap-2.5 px-4 h-14 border-b">
        <div className="p-1.5 rounded-lg bg-primary/10 shrink-0">
          <ShieldCheck className="w-5 h-5 text-primary" aria-hidden />
        </div>
        <div className="min-w-0">
          <p className="font-bold text-sm leading-tight">DDoS Monitor</p>
          <p className="text-[10px] text-muted-foreground">Detection temps reel</p>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto p-2 space-y-0.5">
        {itemsAffiches.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.to}
              to={item.to}
              title={item.hint}
              className={({ isActive }) =>
                cn(
                  'flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                  isActive
                    ? 'bg-sidebar-accent text-sidebar-accent-foreground'
                    : 'text-muted-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-accent-foreground'
                )
              }
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden />
              {item.label}
            </NavLink>
          );
        })}
      </nav>

      {/* Pied */}
      <div className="border-t p-3 space-y-3">
        <div className="flex items-center gap-2">
          <span className="relative flex h-2.5 w-2.5 shrink-0" aria-hidden>
            {running && (
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-500 opacity-60" />
            )}
            <span
              className={cn(
                'relative inline-flex h-2.5 w-2.5 rounded-full',
                running ? 'bg-emerald-500' : 'bg-red-500'
              )}
            />
          </span>
          <div className="min-w-0">
            <p className="text-xs font-medium">{running ? 'Systeme actif' : 'Systeme arrete'}</p>
            <p className="text-[10px] text-muted-foreground truncate">
              {captureBackend
                ? `Capture : ${captureBackend} · ${status?.cycles ?? 0} cycles`
                : 'Etat indisponible'}
            </p>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 pt-1 border-t">
          <div className="min-w-0 pt-2">
            <p className="text-xs font-medium truncate">{user?.username}</p>
            <p className="text-[10px] text-muted-foreground">
              {ROLE_LABELS[user?.role ?? ''] ?? user?.role}
            </p>
          </div>
          <div className="flex items-center gap-1 pt-2">
            <ModeToggle />
            <Button
              variant="ghost"
              size="icon"
              className="h-9 w-9"
              onClick={logout}
              title="Se deconnecter"
            >
              <LogOut className="size-4" />
            </Button>
          </div>
        </div>
      </div>
    </aside>
  );
}
