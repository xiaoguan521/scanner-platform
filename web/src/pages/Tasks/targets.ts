import type { Asset, ScanTask } from '../../types';

export interface RegisteredTargetOption {
  value: string;
  label: string;
}

type TargetAsset = Pick<Asset, 'kind' | 'address' | 'ports' | 'requestedPorts' | 'skippedPorts' | 'quarantinedPorts'>;

/**
 * Build the explicit IP:port choices shown by the task form.
 *
 * Synthetic tasks never connect to the target, so the Server accepts a port
 * that is registered but still waiting for approval. Real Web/ZAP tasks must
 * keep using approved WEB/NON_WEB ports only.
 */
export function registeredTargetOptions(assets: TargetAsset[], includeRegisteredPorts = false): RegisteredTargetOption[] {
  const options: RegisteredTargetOption[] = [];
  for (const asset of assets) {
    if (asset.kind !== 'host') continue;
    const skipped = new Set([...(asset.skippedPorts ?? []), ...(asset.quarantinedPorts ?? [])]);
    const approved = new Set((asset.ports ?? [])
      .filter(port => (port.kind === 'WEB' || port.kind === 'NON_WEB') && !skipped.has(port.port))
      .map(port => port.port));
    const ports = includeRegisteredPorts ? (asset.requestedPorts ?? []).filter(port => !skipped.has(port)) : [...approved];
    for (const port of [...new Set(ports)].sort((a, b) => a - b)) {
      const target = asset.address.includes(':') ? `[${asset.address}]:${port}` : `${asset.address}:${port}`;
      options.push({
        value: target,
        label: `${target}（${approved.has(port) ? '已审批' : '已登记'}）`,
      });
    }
  }
  return options;
}

type TaskTargetFields = Pick<ScanTask, 'engines' | 'targetCount' | 'skippedTargets' | 'portProbePorts' | 'inputPath' | 'chunks'>;

// The list shows the searchable target (address or offline input path) plus a
// short scale line, so the task search box matches a visible column.
export function taskTargetSummary(task: TaskTargetFields): { primary: string; detail: string } {
  const targets = [...new Set(task.chunks?.flatMap(chunk => chunk.targets ?? []) ?? [])];
  const engine = task.engines?.[0];
  if (task.inputPath && targets.length === 0) return { primary: task.inputPath, detail: '离线输入' };
  const primary = targets.length === 0 ? '—' : targets.length === 1 ? targets[0] : `${targets[0]} 等 ${targets.length} 个`;
  if (engine === 'port-probe' || engine === 'auto') {
    return { primary, detail: `${task.targetCount} 台主机 / ${task.portProbePorts?.length ?? 0} 端口` };
  }
  const skipped = task.skippedTargets?.length ?? 0;
  return { primary, detail: skipped ? `${task.targetCount} 个目标，跳过 ${skipped}` : `${task.targetCount} 个目标` };
}
