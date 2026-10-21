import api from './api.service';

export interface FeatureImportance {
  name: string;
  importance: number;
}

export interface FeatureImportanceResponse {
  model?: string;
  n_features?: number;
  attack_id?: number;
  attack_type?: string;
  method?: string;
  flow_source?: 'exact' | 'proto_only' | 'fallback';
  n_flows_analyzed?: number;
  top_features?: FeatureImportance[];
  features?: FeatureImportance[];
}

export const modelService = {
  getGlobalImportance: (topN = 10) =>
    api
      .get<FeatureImportanceResponse>(`/model/feature-importance?top_n=${topN}`)
      .then((r) => r.data),

  getAttackImportance: (attackId: number, topN = 10) =>
    api
      .get<FeatureImportanceResponse>(
        `/model/feature-importance/attack/${attackId}?top_n=${topN}`
      )
      .then((r) => r.data),
};
