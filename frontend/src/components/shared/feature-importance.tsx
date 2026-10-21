import { useQuery } from '@tanstack/react-query';

import { modelService } from '@/service/model.service';

interface Props {
  attackId?: number;
  topN?: number;
}

export function FeatureImportance({ attackId = 0, topN = 8 }: Props) {
  const useGlobal = !attackId || attackId <= 0;

  const { data, isLoading } = useQuery({
    queryKey: ['feature-importance', attackId, topN, useGlobal],
    queryFn: () =>
      useGlobal
        ? modelService.getGlobalImportance(topN)
        : modelService.getAttackImportance(attackId, topN),
  });

  if (isLoading) {
    return (
      <div className="text-sm text-muted-foreground">
        Chargement des features...
      </div>
    );
  }

  if (!data) return null;

  const features = data.features ?? data.top_features ?? [];

  if (features.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        Aucune feature disponible.
      </p>
    );
  }

  const max = Math.max(...features.map((x) => x.importance));

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div className="flex items-center gap-2">
          <h4 className="text-sm font-semibold">
            {useGlobal
              ? 'Features globales du modele (XGBoost)'
              : "Features importantes de l'attaque"}
          </h4>
          {data.flow_source === 'exact' && (
            <span className="text-[10px] px-1.5 py-0.5 bg-green-100 text-green-800 rounded">
              exact
            </span>
          )}
          {data.flow_source === 'proto_only' && (
            <span className="text-[10px] px-1.5 py-0.5 bg-yellow-100 text-yellow-800 rounded">
              protocole
            </span>
          )}
          {data.flow_source === 'fallback' && (
            <span className="text-[10px] px-1.5 py-0.5 bg-orange-100 text-orange-800 rounded">
              générique
            </span>
          )}
        </div>
        <span className="text-xs text-muted-foreground">
          {data.attack_type ? `Type : ${data.attack_type} · ` : ''}
          {features.length}/{data.n_features ?? features.length}
          {data.n_flows_analyzed ? ` · ${data.n_flows_analyzed} flux` : ''}
        </span>
      </div>
      <div className="space-y-2">
        {features.map((f) => {
          const pct = max > 0 ? (f.importance / max) * 100 : 0;
          return (
            <div key={f.name} className="space-y-1">
              <div className="flex justify-between text-xs">
                <span className="font-mono">{f.name}</span>
                <span className="text-muted-foreground">
                  {(f.importance * 100).toFixed(2)}%
                </span>
              </div>
              <div className="h-2 bg-muted rounded-full overflow-hidden">
                <div
                  className="h-full bg-primary rounded-full transition-all"
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
