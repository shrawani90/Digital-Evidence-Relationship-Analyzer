import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  EvidenceEntity,
  EvidenceRelation,
  IndirectPath,
  EntityType,
  ActiveGraphPathContext,
  DsctGraphHighlight,
} from '../types';
import {
  User,
  Laptop,
  FileCode,
  Key,
  Activity,
  Globe,
  ZoomIn,
  ZoomOut,
  Maximize2,
  RotateCcw,
  Route,
  Search,
  Eye,
  ArrowRight,
  X,
  Crosshair,
  Sparkles,
  Layers,
  Plus,
  Link2,
  ArrowLeftRight,
  AlertCircle,
} from 'lucide-react';
import type { DbMutationResult, InitialEntityLinkInput } from './EvidenceDatabase';

const GRAPH_PREDICATE_PRESETS: Record<EntityType, string[]> = {
  person: ['owns', 'operates', 'accessed', 'logged_into', 'triggered', 'communicated_with'],
  device: ['contains', 'connected_to', 'executed', 'authenticated_to', 'beacons_to', 'exfiltrated_to'],
  file: ['accessed_by', 'executed', 'harvested_tokens_for', 'routed_funds_to', 'modified'],
  account: ['authenticated_to', 'connected_from', 'deposited_in', 'transferred_to', 'uses'],
  event: ['triggered', 'connected_to', 'exfiltrated_to', 'broadcasted'],
  ip: ['connected_to', 'connected_from', 'beacons_to', 'communicated_with'],
};

interface GraphViewProps {
  entities: EvidenceEntity[];
  relations: EvidenceRelation[];
  indirectPaths: IndirectPath[];
  selectedEntityId: string | null;
  onSelectEntity: (id: string | null) => void;
  onAddEntity?: (
    entity: EvidenceEntity,
    initialLink?: InitialEntityLinkInput
  ) => Promise<DbMutationResult> | void;
  onAddRelation?: (relation: EvidenceRelation) => Promise<DbMutationResult> | void;
  initialFocusPath?: { source: string; target?: string; nonce: number } | null;
  onExplainPath?: (path: { source: string; target: string; hops: number; path: string[] }) => void;
  onActivePathChange?: (path: ActiveGraphPathContext | null) => void;
  dsctHighlight?: DsctGraphHighlight | null;
  onClearDsctHighlight?: () => void;
}

const TYPE_CONFIG: Record<
  EntityType,
  {
    label: string;
    shortLabel: string;
    color: string;
    stroke: string;
    bg: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  person: {
    label: 'Person',
    shortLabel: 'Person',
    color: 'text-amber-400',
    stroke: '#f59e0b',
    bg: 'bg-amber-500/10',
    icon: User,
  },
  device: {
    label: 'Device',
    shortLabel: 'Device',
    color: 'text-sky-400',
    stroke: '#38bdf8',
    bg: 'bg-sky-500/10',
    icon: Laptop,
  },
  file: {
    label: 'File',
    shortLabel: 'File',
    color: 'text-emerald-400',
    stroke: '#10b981',
    bg: 'bg-emerald-500/10',
    icon: FileCode,
  },
  account: {
    label: 'Account',
    shortLabel: 'Account',
    color: 'text-violet-400',
    stroke: '#a78bfa',
    bg: 'bg-violet-500/10',
    icon: Key,
  },
  event: {
    label: 'Event',
    shortLabel: 'Event',
    color: 'text-rose-400',
    stroke: '#f43f5e',
    bg: 'bg-rose-500/10',
    icon: Activity,
  },
  ip: {
    label: 'IP Address',
    shortLabel: 'IP',
    color: 'text-cyan-400',
    stroke: '#22d3ee',
    bg: 'bg-cyan-500/10',
    icon: Globe,
  },
};

interface CanvasNode {
  id: string;
  name: string;
  type: EntityType;
  x: number;
  y: number;
}

interface BBox {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

interface ShortestPathResult {
  found: boolean;
  hops: number;
  nodeIds: string[];
  edgeIds: Set<string>;
  explanation: string;
}

const NODE_RADIUS = 24;

function boxesOverlap(a: BBox, b: BBox, pad = 6): boolean {
  return !(
    a.x2 + pad <= b.x1 ||
    a.x1 >= b.x2 + pad ||
    a.y2 + pad <= b.y1 ||
    a.y1 >= b.y2 + pad
  );
}

function placeNonOverlapping(
  cx: number,
  cy: number,
  width: number,
  height: number,
  occupied: BBox[],
  nx = 0,
  ny = -1
): { x: number; y: number; displaced: boolean } {
  const halfW = width / 2;
  const halfH = height / 2;

  const makeBox = (x: number, y: number): BBox => ({
    x1: x - halfW,
    y1: y - halfH,
    x2: x + halfW,
    y2: y + halfH,
  });

  const fits = (x: number, y: number) => {
    const candidate = makeBox(x, y);
    return !occupied.some((b) => boxesOverlap(candidate, b, 6));
  };

  if (fits(cx, cy)) {
    occupied.push(makeBox(cx, cy));
    return { x: cx, y: cy, displaced: false };
  }

  // Orthogonal & spiral search offsets so badges/labels never collide
  const stepDistances = [22, 40, 58, 78, 100, 126];
  const tx = -ny;
  const ty = nx;

  for (const dist of stepDistances) {
    const candidates = [
      { x: cx + nx * dist, y: cy + ny * dist },
      { x: cx - nx * dist, y: cy - ny * dist },
      { x: cx + nx * dist * 0.8 + tx * dist * 0.65, y: cy + ny * dist * 0.8 + ty * dist * 0.65 },
      { x: cx + nx * dist * 0.8 - tx * dist * 0.65, y: cy + ny * dist * 0.8 - ty * dist * 0.65 },
      { x: cx - nx * dist * 0.8 + tx * dist * 0.65, y: cy - ny * dist * 0.8 + ty * dist * 0.65 },
      { x: cx - nx * dist * 0.8 - tx * dist * 0.65, y: cy - ny * dist * 0.8 - ty * dist * 0.65 },
      { x: cx, y: cy - dist },
      { x: cx, y: cy + dist },
    ];
    for (const pt of candidates) {
      if (fits(pt.x, pt.y)) {
        occupied.push(makeBox(pt.x, pt.y));
        return { x: pt.x, y: pt.y, displaced: true };
      }
    }
  }

  const fallbackX = cx + nx * 36;
  const fallbackY = cy + ny * 36;
  occupied.push(makeBox(fallbackX, fallbackY));
  return { x: fallbackX, y: fallbackY, displaced: true };
}

/**
 * Computes a clean, spacious topological layered layout so nodes never cluster
 * on initial render and directed forensic flows read naturally left-to-right.
 */
function computeSpaciousLayout(
  entities: EvidenceEntity[],
  relations: EvidenceRelation[],
  width: number,
  height: number
): CanvasNode[] {
  if (entities.length === 0) return [];

  const inDegree = new Map<string, number>();
  const outgoing = new Map<string, string[]>();
  entities.forEach((e) => {
    inDegree.set(e.id, 0);
    outgoing.set(e.id, []);
  });

  relations.forEach((r) => {
    if (outgoing.has(r.source) && inDegree.has(r.target)) {
      outgoing.get(r.source)!.push(r.target);
      inDegree.set(r.target, (inDegree.get(r.target) || 0) + 1);
    }
  });

  // Assign topological columns via BFS from roots
  const layerMap = new Map<string, number>();
  const roots = entities.filter((e) => (inDegree.get(e.id) || 0) === 0);
  const queue: string[] = roots.length > 0 ? roots.map((r) => r.id) : [entities[0].id];
  queue.forEach((id) => layerMap.set(id, 0));

  let cursor = 0;
  while (cursor < queue.length) {
    const curr = queue[cursor++];
    const currLayer = layerMap.get(curr) ?? 0;
    for (const nextId of outgoing.get(curr) || []) {
      const candidateLayer = currLayer + 1;
      if (!layerMap.has(nextId)) {
        layerMap.set(nextId, candidateLayer);
        queue.push(nextId);
      } else if (candidateLayer > (layerMap.get(nextId) ?? 0) && candidateLayer <= entities.length) {
        layerMap.set(nextId, candidateLayer);
      }
    }
  }

  // Fallback by semantic entity type for disconnected nodes
  const typeLayerFallback: Record<EntityType, number> = {
    person: 0,
    device: 1,
    file: 2,
    account: 3,
    event: 3,
    ip: 4,
  };
  entities.forEach((e) => {
    if (!layerMap.has(e.id)) {
      layerMap.set(e.id, typeLayerFallback[e.type] ?? 1);
    }
  });

  const columns = new Map<number, EvidenceEntity[]>();
  entities.forEach((e) => {
    const col = layerMap.get(e.id) ?? 0;
    if (!columns.has(col)) columns.set(col, []);
    columns.get(col)!.push(e);
  });

  const sortedCols = Array.from(columns.keys()).sort((a, b) => a - b);
  const colCount = sortedCols.length;
  const isCompactWidth = width < 880;
  const colSpacing = Math.max(
    isCompactWidth ? 195 : 220,
    Math.min(270, (width - (isCompactWidth ? 160 : 220)) / Math.max(1, colCount - 1))
  );
  const totalW = (colCount - 1) * colSpacing;
  const startX = Math.max(125, (width - totalW) / 2);

  const safeTop = 76;
  const safeBottom = height < 560 ? 150 : 136;
  const usableHeight = Math.max(210, height - safeTop - safeBottom);

  const result: CanvasNode[] = [];
  sortedCols.forEach((colKey, colIdx) => {
    const items = columns.get(colKey)!;
    const rowSpacing = Math.max(122, Math.min(168, usableHeight / Math.max(1, items.length)));
    const totalH = (items.length - 1) * rowSpacing;
    const startY = Math.max(safeTop + 26, safeTop + (usableHeight - totalH) * 0.45);

    items.forEach((ent, rowIdx) => {
      // Gentle stagger on tall columns to keep horizontal edges clean
      const staggerX = items.length > 2 ? (rowIdx % 2 === 0 ? -14 : 14) : 0;
      const staggerY = colIdx % 2 === 1 && items.length === 1 ? -14 : 0;
      result.push({
        id: ent.id,
        name: ent.name,
        type: ent.type,
        x: Math.round(startX + colIdx * colSpacing + staggerX),
        y: Math.round(startY + rowIdx * rowSpacing + staggerY),
      });
    });
  });

  return result;
}

function findShortestDirectedPath(
  startId: string,
  endId: string,
  entities: EvidenceEntity[],
  relations: EvidenceRelation[]
): ShortestPathResult | null {
  if (!startId || !endId || startId === endId) return null;

  const adj = new Map<string, EvidenceRelation[]>();
  relations.forEach((r) => {
    if (!adj.has(r.source)) adj.set(r.source, []);
    adj.get(r.source)!.push(r);
  });

  const visited = new Set<string>([startId]);
  const parentEdge = new Map<string, EvidenceRelation>();
  const queue: string[] = [startId];

  let found = false;
  while (queue.length > 0) {
    const curr = queue.shift()!;
    if (curr === endId) {
      found = true;
      break;
    }
    for (const rel of adj.get(curr) || []) {
      if (!visited.has(rel.target)) {
        visited.add(rel.target);
        parentEdge.set(rel.target, rel);
        queue.push(rel.target);
      }
    }
  }

  const nameById = new Map(entities.map((e) => [e.id, e.name]));

  if (!found) {
    return {
      found: false,
      hops: 0,
      nodeIds: [startId, endId],
      edgeIds: new Set<string>(),
      explanation: `No directed evidentiary chain exists from ${nameById.get(startId) || startId} to ${
        nameById.get(endId) || endId
      }.`,
    };
  }

  const chainEdges: EvidenceRelation[] = [];
  const nodeIds: string[] = [endId];
  let curr = endId;
  while (curr !== startId) {
    const edge = parentEdge.get(curr)!;
    chainEdges.unshift(edge);
    nodeIds.unshift(edge.source);
    curr = edge.source;
  }

  const explanation = chainEdges
    .map((e) => `${nameById.get(e.source) || e.source} —[${e.label}]→ ${nameById.get(e.target) || e.target}`)
    .join(' · ');

  return {
    found: true,
    hops: chainEdges.length,
    nodeIds,
    edgeIds: new Set(chainEdges.map((e) => e.id)),
    explanation,
  };
}

export const GraphView: React.FC<GraphViewProps> = ({
  entities,
  relations,
  indirectPaths,
  selectedEntityId,
  onSelectEntity,
  onAddEntity,
  onAddRelation,
  initialFocusPath,
  onExplainPath,
  onActivePathChange,
  dsctHighlight,
  onClearDsctHighlight,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [nodes, setNodes] = useState<CanvasNode[]>([]);
  const [showIndirect, setShowIndirect] = useState<boolean>(true);
  const [showAllHopBadges, setShowAllHopBadges] = useState<boolean>(false);
  const [hoveredIndirectIdx, setHoveredIndirectIdx] = useState<number | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [filterType, setFilterType] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [pathStart, setPathStart] = useState<string>('');
  const [pathEnd, setPathEnd] = useState<string>('');
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isLegendOpen, setIsLegendOpen] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1180 : true
  );
  const hasUserAdjustedViewportRef = useRef<boolean>(false);
  const hasUserDraggedNodeRef = useRef<boolean>(false);
  const prevRelationKeyRef = useRef<string>('');
  const nodesRef = useRef<CanvasNode[]>([]);

  // In-Graph Quick Add Entity & Quick Connect Path Modals
  const [showQuickEntityModal, setShowQuickEntityModal] = useState<boolean>(false);
  const [quickEntType, setQuickEntType] = useState<EntityType>('person');
  const [quickEntId, setQuickEntId] = useState<string>('');
  const [quickEntName, setQuickEntName] = useState<string>('');
  const [quickEntDesc, setQuickEntDesc] = useState<string>('');
  const [quickLinkEnabled, setQuickLinkEnabled] = useState<boolean>(true);
  const [quickLinkDirection, setQuickLinkDirection] = useState<'outgoing' | 'incoming'>('outgoing');
  const [quickLinkPeerId, setQuickLinkPeerId] = useState<string>('');
  const [quickLinkPredicate, setQuickLinkPredicate] = useState<string>('owns');
  const [quickEntError, setQuickEntError] = useState<string | null>(null);

  const [showQuickLinkModal, setShowQuickLinkModal] = useState<boolean>(false);
  const [quickRelSource, setQuickRelSource] = useState<string>('');
  const [quickRelTarget, setQuickRelTarget] = useState<string>('');
  const [quickRelLabel, setQuickRelLabel] = useState<string>('owns');
  const [quickRelError, setQuickRelError] = useState<string | null>(null);
  const [quickSaving, setQuickSaving] = useState<boolean>(false);

  // Pointer drag/pan refs to avoid jumpiness and distinguish drag from click
  const dragNodeRef = useRef<{
    id: string;
    offsetX: number;
    offsetY: number;
    startClientX: number;
    startClientY: number;
    moved: boolean;
  } | null>(null);
  const panRef = useRef<{
    startClientX: number;
    startClientY: number;
    originX: number;
    originY: number;
  } | null>(null);
  const [draggingNodeId, setDraggingNodeId] = useState<string | null>(null);
  const [isPanning, setIsPanning] = useState<boolean>(false);

  useEffect(() => {
    nodesRef.current = nodes;
  }, [nodes]);

  const entityKey = useMemo(() => entities.map((e) => e.id).join('|'), [entities]);
  const relationKey = useMemo(
    () =>
      relations
        .map((r) => `${r.source}->${r.target}:${r.label}`)
        .sort()
        .join('|'),
    [relations]
  );

  // Fit graph cleanly into the visible container while preserving generous clearance above Vera & bottom overlays
  const fitToView = useCallback(
    (targetNodes: CanvasNode[]) => {
      const el = containerRef.current;
      if (!el || targetNodes.length === 0) {
        setZoom(1);
        setPan({ x: 0, y: 0 });
        return;
      }
      const vw = el.clientWidth || 1000;
      const vh = el.clientHeight || 580;
      const isNarrowPane = vw < 1100;

      let minX = Infinity;
      let maxX = -Infinity;
      let minY = Infinity;
      let maxY = -Infinity;
      const arcPadY = showIndirect && indirectPaths.length > 0 ? 44 : 12;
      targetNodes.forEach((n) => {
        const labelHalfW = Math.max(85, Math.min(118, n.name.length * 3.7 + 16));
        minX = Math.min(minX, n.x - labelHalfW);
        maxX = Math.max(maxX, n.x + labelHalfW);
        minY = Math.min(minY, n.y - (52 + arcPadY));
        maxY = Math.max(maxY, n.y + (72 + arcPadY));
      });

      const graphW = Math.max(240, maxX - minX);
      const graphH = Math.max(180, maxY - minY);

      // Reserve top toolbar/banner clearance and bottom clearance above Vera & legend/path bar
      const safeTop = dsctHighlight ? (vw < 1280 ? 124 : 84) : 66;
      const safeBottom = isNarrowPane
        ? Math.max(118, Math.min(168, Math.round(vh * 0.27)))
        : Math.max(112, Math.min(144, Math.round(vh * 0.22)));
      const safeSideX = vw < 720 ? 32 : isNarrowPane ? 52 : 84;

      const usableW = Math.max(220, vw - safeSideX * 2);
      const usableH = Math.max(180, vh - safeTop - safeBottom);
      const usableCenterY = safeTop + usableH * 0.46;

      const nextZoom = Math.max(0.4, Math.min(1.12, Math.min(usableW / graphW, usableH / graphH)));
      const centerX = (minX + maxX) / 2;
      const centerY = (minY + maxY) / 2;

      setZoom(Number(nextZoom.toFixed(2)));
      setPan({
        x: vw / 2 - centerX * nextZoom,
        y: usableCenterY - centerY * nextZoom,
      });
    },
    [dsctHighlight, showIndirect, indirectPaths.length]
  );

  // Recompute spacious layout when entity set changes OR when edges change before manual node dragging
  useEffect(() => {
    const el = containerRef.current;
    const w = el?.clientWidth || 1080;
    const h = el?.clientHeight || 580;
    const edgesChanged = prevRelationKeyRef.current !== '' && prevRelationKeyRef.current !== relationKey;
    prevRelationKeyRef.current = relationKey;

    setNodes((prev) => {
      const prevIds = new Set(prev.map((n) => n.id));
      const sameSet = prev.length === entities.length && entities.every((e) => prevIds.has(e.id));
      if (sameSet && (!edgesChanged || hasUserDraggedNodeRef.current)) {
        return prev.map((n) => {
          const fresh = entities.find((e) => e.id === n.id);
          return fresh ? { ...n, name: fresh.name, type: fresh.type } : n;
        });
      }
      hasUserAdjustedViewportRef.current = false;
      if (!sameSet) {
        hasUserDraggedNodeRef.current = false;
      }
      const next = computeSpaciousLayout(entities, relations, w, h);
      requestAnimationFrame(() => fitToView(next));
      return next;
    });
  }, [entityKey, relationKey, entities, relations, fitToView]);

  // Apply external focus path (e.g. "View Path on Graph" from Evidence Database)
  useEffect(() => {
    if (!initialFocusPath) return;
    setFilterType('all');
    setSearchQuery('');
    if (initialFocusPath.source && initialFocusPath.target) {
      setPathStart(initialFocusPath.source);
      setPathEnd(initialFocusPath.target);
      onSelectEntity(initialFocusPath.source);
    } else if (initialFocusPath.source) {
      onSelectEntity(initialFocusPath.source);
    }
  }, [initialFocusPath, onSelectEntity]);

  // Auto-refit graph when side-panel / viewport container resizes before manual pan or zoom
  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    let rafId = 0;
    const observer = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (!rect || rect.width < 120 || rect.height < 120) return;
      if (hasUserAdjustedViewportRef.current || nodesRef.current.length === 0) return;
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        fitToView(nodesRef.current);
      });
    });
    observer.observe(el);
    return () => {
      cancelAnimationFrame(rafId);
      observer.disconnect();
    };
  }, [fitToView]);

  // Keep path selections valid if entities change (e.g. case switch)
  useEffect(() => {
    if (pathStart && !entities.some((e) => e.id === pathStart)) setPathStart('');
    if (pathEnd && !entities.some((e) => e.id === pathEnd)) setPathEnd('');
  }, [entities, pathStart, pathEnd]);

  // Apply DSCT module highlight overrides (e.g. Warshall R+ focus path)
  useEffect(() => {
    if (!dsctHighlight) return;
    if (dsctHighlight.showIndirectOverride !== undefined) {
      setShowIndirect(dsctHighlight.showIndirectOverride);
    }
    if (dsctHighlight.focusPath) {
      setFilterType('all');
      setPathStart(dsctHighlight.focusPath.source);
      setPathEnd(dsctHighlight.focusPath.target);
    }
  }, [dsctHighlight]);

  const dsctHighlightedNodeSet = useMemo(
    () => new Set(dsctHighlight?.nodeIds || []),
    [dsctHighlight]
  );

  const dsctHighlightedEdgeSet = useMemo(() => {
    const s = new Set<string>();
    (dsctHighlight?.edgePairs || []).forEach((ep) => s.add(`${ep.source}->${ep.target}`));
    return s;
  }, [dsctHighlight]);

  const dsctNodeClusterMap = useMemo(() => {
    const map = new Map<string, { label: string; color: string }>();
    (dsctHighlight?.clusterGroups || []).forEach((g) => {
      g.nodeIds.forEach((id) => map.set(id, { label: g.label, color: g.color }));
    });
    return map;
  }, [dsctHighlight]);

  const isDsctOverlayActive = Boolean(
    dsctHighlight &&
      (dsctHighlight.nodeIds.length > 0 || (dsctHighlight.edgePairs?.length || 0) > 0)
  );

  const handleResetLayout = () => {
    const el = containerRef.current;
    const w = el?.clientWidth || 1080;
    const h = el?.clientHeight || 580;
    hasUserAdjustedViewportRef.current = false;
    hasUserDraggedNodeRef.current = false;
    const fresh = computeSpaciousLayout(entities, relations, w, h);
    setNodes(fresh);
    fitToView(fresh);
  };

  const openQuickEntityComposer = (presetType: EntityType = 'person') => {
    setQuickEntType(presetType);
    setQuickEntId('');
    setQuickEntName('');
    setQuickEntDesc('');
    setQuickLinkEnabled(entities.length > 0);
    setQuickLinkDirection('outgoing');
    setQuickLinkPeerId(selectedEntityId || entities[0]?.id || '');
    setQuickLinkPredicate(GRAPH_PREDICATE_PRESETS[presetType][0] || 'owns');
    setQuickEntError(null);
    setShowQuickEntityModal(true);
  };

  const openQuickLinkComposer = (src?: string, dst?: string) => {
    const resolvedSrc = src || selectedEntityId || pathStart || entities[0]?.id || '';
    const resolvedDst =
      dst && dst !== resolvedSrc
        ? dst
        : pathEnd && pathEnd !== resolvedSrc
        ? pathEnd
        : entities.find((e) => e.id !== resolvedSrc)?.id || '';
    const srcEnt = entities.find((e) => e.id === resolvedSrc);
    setQuickRelSource(resolvedSrc);
    setQuickRelTarget(resolvedDst);
    setQuickRelLabel(srcEnt ? GRAPH_PREDICATE_PRESETS[srcEnt.type][0] : 'owns');
    setQuickRelError(null);
    setShowQuickLinkModal(true);
  };

  const handleQuickEntitySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onAddEntity) return;
    setQuickEntError(null);
    const normalizedId = quickEntId.trim().replace(/[\s|]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '');
    const cleanName = quickEntName.trim();
    if (!normalizedId || !cleanName) {
      setQuickEntError('Entity identifier and display name are required.');
      return;
    }
    if (entities.some((item) => item.id.toLowerCase() === normalizedId.toLowerCase())) {
      setQuickEntError(`Entity ID "${normalizedId}" already exists in this case.`);
      return;
    }

    let initialLink: InitialEntityLinkInput | undefined;
    if (quickLinkEnabled && entities.length > 0) {
      const cleanPred = quickLinkPredicate.trim();
      if (!quickLinkPeerId) {
        setQuickEntError('Choose an existing node to connect to, or uncheck "Connect into a path now".');
        return;
      }
      if (!cleanPred) {
        setQuickEntError('Enter a relation predicate label (e.g., owns, operates, connected_to).');
        return;
      }
      initialLink = {
        direction: quickLinkDirection,
        peerEntityId: quickLinkPeerId,
        label: cleanPred,
      };
    }

    setQuickSaving(true);
    try {
      const res = await onAddEntity(
        {
          id: normalizedId,
          name: cleanName,
          type: quickEntType,
          description: quickEntDesc.trim() || undefined,
        },
        initialLink
      );
      if (res && !res.ok) {
        setQuickEntError(res.error || 'Unable to save entity to SQLite.');
        return;
      }
      setShowQuickEntityModal(false);
      setFilterType('all');
      setSearchQuery('');
      const createdId = res?.entityId || normalizedId;
      onSelectEntity(createdId);
      if (res?.relation) {
        setPathStart(res.relation.source);
        setPathEnd(res.relation.target);
      }
    } finally {
      setQuickSaving(false);
    }
  };

  const handleQuickLinkSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onAddRelation) return;
    setQuickRelError(null);
    const cleanLabel = quickRelLabel.trim();
    if (!quickRelSource || !quickRelTarget || !cleanLabel) {
      setQuickRelError('Source entity, target entity, and relation predicate are required.');
      return;
    }
    if (quickRelSource === quickRelTarget) {
      setQuickRelError('Source and target entities must be distinct.');
      return;
    }

    setQuickSaving(true);
    try {
      const payload: EvidenceRelation = {
        id: `rel_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        source: quickRelSource,
        target: quickRelTarget,
        label: cleanLabel,
        timestamp: new Date().toISOString(),
        confidence: 0.95,
      };
      const res = await onAddRelation(payload);
      if (res && !res.ok) {
        setQuickRelError(res.error || 'Unable to save directed path to SQLite.');
        return;
      }
      setShowQuickLinkModal(false);
      setFilterType('all');
      setSearchQuery('');
      const savedRel = res?.relation || payload;
      setPathStart(savedRel.source);
      setPathEnd(savedRel.target);
    } finally {
      setQuickSaving(false);
    }
  };

  // Filtered nodes
  const filteredNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return nodes.filter((n) => {
      if (filterType !== 'all' && n.type !== filterType) return false;
      if (q && !n.name.toLowerCase().includes(q) && !n.id.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [nodes, filterType, searchQuery]);

  const activeNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes]);
  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  // Active shortest directed path
  const activePath = useMemo(
    () => findShortestDirectedPath(pathStart, pathEnd, entities, relations),
    [pathStart, pathEnd, entities, relations]
  );

  // Detect if a reverse directed path exists when forward path is not found
  const reversePathFound = useMemo(() => {
    if (!activePath || activePath.found || !pathStart || !pathEnd) return false;
    return Boolean(findShortestDirectedPath(pathEnd, pathStart, entities, relations)?.found);
  }, [activePath, pathStart, pathEnd, entities, relations]);

  const isPathHighlightActive = Boolean(activePath && activePath.found);

  useEffect(() => {
    if (!onActivePathChange) return;
    if (activePath?.found && pathStart && pathEnd) {
      onActivePathChange({
        source: pathStart,
        target: pathEnd,
        hops: activePath.hops,
        nodeIds: activePath.nodeIds,
        explanation: activePath.explanation,
      });
    } else {
      onActivePathChange(null);
    }
  }, [activePath, pathStart, pathEnd, onActivePathChange]);

  const pathNodeOrder = useMemo(() => {
    const map = new Map<string, number>();
    if (activePath?.found) {
      activePath.nodeIds.forEach((id, idx) => map.set(id, idx + 1));
    }
    return map;
  }, [activePath]);

  // Selected entity data & connections
  const selectedEntity = useMemo(
    () => entities.find((e) => e.id === selectedEntityId),
    [entities, selectedEntityId]
  );

  const entityConnections = useMemo(() => {
    if (!selectedEntityId) return { incoming: [], outgoing: [], indirect: [] };
    return {
      outgoing: relations.filter((r) => r.source === selectedEntityId),
      incoming: relations.filter((r) => r.target === selectedEntityId),
      indirect: indirectPaths.filter(
        (p) => p.source === selectedEntityId || p.target === selectedEntityId
      ),
    };
  }, [selectedEntityId, relations, indirectPaths]);

  // Convert client pointer to SVG world coordinates
  const clientToWorld = useCallback(
    (clientX: number, clientY: number) => {
      const rect = containerRef.current?.getBoundingClientRect();
      const localX = clientX - (rect?.left ?? 0);
      const localY = clientY - (rect?.top ?? 0);
      return {
        x: (localX - pan.x) / zoom,
        y: (localY - pan.y) / zoom,
      };
    },
    [pan, zoom]
  );

  // Canvas pointer handlers
  const handleCanvasPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest('[data-graph-interactive="true"]')) return;
    panRef.current = {
      startClientX: e.clientX,
      startClientY: e.clientY,
      originX: pan.x,
      originY: pan.y,
    };
    setIsPanning(true);
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const handleCanvasPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (dragNodeRef.current) {
      const drag = dragNodeRef.current;
      const dx = e.clientX - drag.startClientX;
      const dy = e.clientY - drag.startClientY;
      if (!drag.moved && Math.hypot(dx, dy) > 4) {
        drag.moved = true;
        hasUserDraggedNodeRef.current = true;
      }
      const world = clientToWorld(e.clientX, e.clientY);
      const nextX = world.x - drag.offsetX;
      const nextY = world.y - drag.offsetY;
      setNodes((prev) =>
        prev.map((n) => (n.id === drag.id ? { ...n, x: nextX, y: nextY } : n))
      );
      return;
    }

    if (panRef.current) {
      const p = panRef.current;
      if (Math.hypot(e.clientX - p.startClientX, e.clientY - p.startClientY) > 4) {
        hasUserAdjustedViewportRef.current = true;
      }
      setPan({
        x: p.originX + (e.clientX - p.startClientX),
        y: p.originY + (e.clientY - p.startClientY),
      });
    }
  };

  const handleCanvasPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    if (dragNodeRef.current) {
      const { id, moved } = dragNodeRef.current;
      dragNodeRef.current = null;
      setDraggingNodeId(null);
      if (!moved) {
        onSelectEntity(selectedEntityId === id ? null : id);
      }
    }
    if (panRef.current) {
      panRef.current = null;
      setIsPanning(false);
    }
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
  };

  const handleWheelZoom = (e: React.WheelEvent<HTMLDivElement>) => {
    e.preventDefault();
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    hasUserAdjustedViewportRef.current = true;
    const pointerX = e.clientX - rect.left;
    const pointerY = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.1 : 0.91;
    const nextZoom = Math.max(0.4, Math.min(2.4, Number((zoom * factor).toFixed(3))));
    const scaleRatio = nextZoom / zoom;
    setZoom(nextZoom);
    setPan({
      x: pointerX - (pointerX - pan.x) * scaleRatio,
      y: pointerY - (pointerY - pan.y) * scaleRatio,
    });
  };

  const handleNodePointerDown = (e: React.PointerEvent<SVGGElement>, node: CanvasNode) => {
    e.stopPropagation();
    const world = clientToWorld(e.clientX, e.clientY);
    dragNodeRef.current = {
      id: node.id,
      offsetX: world.x - node.x,
      offsetY: world.y - node.y,
      startClientX: e.clientX,
      startClientY: e.clientY,
      moved: false,
    };
    setDraggingNodeId(node.id);
    containerRef.current?.setPointerCapture(e.pointerId);
  };

  // Pre-compute non-overlapping label & badge geometry across nodes, direct edges, and indirect arcs
  const labelGeometry = useMemo(() => {
    const occupied: BBox[] = [];

    // 1. Reserve node circles and entity name labels first (highest priority)
    const nodeLabels = new Map<string, { width: number; text: string }>();
    filteredNodes.forEach((n) => {
      occupied.push({
        x1: n.x - NODE_RADIUS - 6,
        y1: n.y - NODE_RADIUS - 6,
        x2: n.x + NODE_RADIUS + 6,
        y2: n.y + NODE_RADIUS + 6,
      });
      const displayLabel = n.name.length > 26 ? `${n.name.slice(0, 25)}…` : n.name;
      const w = Math.max(76, displayLabel.length * 6.9 + 20);
      nodeLabels.set(n.id, { width: w, text: displayLabel });
      occupied.push({
        x1: n.x - w / 2,
        y1: n.y + 30,
        x2: n.x + w / 2,
        y2: n.y + 52,
      });
    });

    // 2. Direct relation chips with collision avoidance
    const directPlaced = relations
      .map((rel) => {
        const sNode = nodeById.get(rel.source);
        const tNode = nodeById.get(rel.target);
        if (!sNode || !tNode) return null;
        if (!activeNodeIds.has(sNode.id) || !activeNodeIds.has(tNode.id)) return null;

        const dx = tNode.x - sNode.x;
        const dy = tNode.y - sNode.y;
        const dist = Math.hypot(dx, dy) || 1;
        const ux = dx / dist;
        const uy = dy / dist;

        const x1 = sNode.x + ux * (NODE_RADIUS + 4);
        const y1 = sNode.y + uy * (NODE_RADIUS + 4);
        const x2 = tNode.x - ux * (NODE_RADIUS + 8);
        const y2 = tNode.y - uy * (NODE_RADIUS + 8);

        const mx = (x1 + x2) / 2;
        const my = (y1 + y2) / 2;
        const nx = -uy;
        const ny = ux;

        const chipW = Math.max(58, rel.label.length * 6.6 + 18);
        const chipH = 20;
        const pos = placeNonOverlapping(mx, my, chipW, chipH, occupied, nx, ny);

        return {
          rel,
          x1,
          y1,
          x2,
          y2,
          mx,
          my,
          chipX: pos.x,
          chipY: pos.y,
          chipW,
          chipH,
          displaced: pos.displaced,
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);

    // 3. Indirect transitive arcs (R+) with stratified altitude lanes and decluttered hop badges
    // Group by hop distance and fan upper (even hops) vs lower (odd hops) so arcs never stack in the center
    const visibleIndirect = showIndirect
      ? indirectPaths.filter((p) => {
          const sNode = nodeById.get(p.source);
          const tNode = nodeById.get(p.target);
          return Boolean(sNode && tNode && activeNodeIds.has(sNode.id) && activeNodeIds.has(tNode.id));
        })
      : [];

    // Pick clean default visible badges when many indirect paths exist so canvas stays readable
    const pinnedBadgeKeys = new Set<string>();
    if (showAllHopBadges || visibleIndirect.length <= 4) {
      visibleIndirect.forEach((p) => pinnedBadgeKeys.add(`${p.source}->${p.target}`));
    } else {
      // Pin the longest-reach path for each distinct hop count (max 4 non-cluttered overview badges)
      const byHop = new Map<number, IndirectPath>();
      visibleIndirect.forEach((p) => {
        if (!byHop.has(p.hops)) byHop.set(p.hops, p);
      });
      Array.from(byHop.values())
        .slice(0, 4)
        .forEach((p) => pinnedBadgeKeys.add(`${p.source}->${p.target}`));
    }

    const sideLaneCounts = { upper: 0, lower: 0 };

    const indirectPlaced = visibleIndirect.map((path, idx) => {
      const sNode = nodeById.get(path.source)!;
      const tNode = nodeById.get(path.target)!;

      const dx = tNode.x - sNode.x;
      const dy = tNode.y - sNode.y;
      const dist = Math.hypot(dx, dy) || 1;
      const ux = dx / dist;
      const uy = dy / dist;
      const nx = -uy;
      const ny = ux;

      // Alternate upper/lower lanes cleanly by hop parity + lane index
      const useUpper = path.hops % 2 === 0;
      const laneIdx = useUpper ? sideLaneCounts.upper++ : sideLaneCounts.lower++;
      const side = useUpper ? -1 : 1;
      const arcOffset = side * (62 + Math.min(path.hops - 1, 5) * 26 + (laneIdx % 4) * 18);

      const mx = (sNode.x + tNode.x) / 2;
      const my = (sNode.y + tNode.y) / 2;
      const cx = mx + nx * arcOffset;
      const cy = my + ny * arcOffset;

      // Spread badge anchor slightly along the Bezier parameter t in [0.36, 0.64] by lane index to avoid center pileup
      const tOffsets = [0.5, 0.4, 0.6, 0.44, 0.56];
      const tParam = tOffsets[laneIdx % tOffsets.length];
      const oneMinusT = 1 - tParam;
      const curveAnchorX =
        oneMinusT * oneMinusT * sNode.x + 2 * oneMinusT * tParam * cx + tParam * tParam * tNode.x;
      const curveAnchorY =
        oneMinusT * oneMinusT * sNode.y + 2 * oneMinusT * tParam * cy + tParam * tParam * tNode.y;

      const badgeText = `+${path.hops}h`;
      const fullBadgeText = `+${path.hops} hops`;
      const badgeW = Math.max(46, fullBadgeText.length * 6.1 + 12);
      const badgeH = 19;

      const key = `${path.source}->${path.target}`;
      const isFocusedArc =
        (pathStart === path.source && pathEnd === path.target) ||
        selectedEntityId === path.source ||
        selectedEntityId === path.target ||
        hoveredNodeId === path.source ||
        hoveredNodeId === path.target ||
        hoveredIndirectIdx === idx ||
        dsctHighlightedEdgeSet.has(key);

      const showBadge = showAllHopBadges || isFocusedArc || pinnedBadgeKeys.has(key);

      // Reserve collision box only when badge is actually shown so hidden badges don't push visible ones away
      const badgePos = showBadge
        ? placeNonOverlapping(
            curveAnchorX,
            curveAnchorY,
            badgeW + 4,
            badgeH + 4,
            occupied,
            nx * side,
            ny * side
          )
        : { x: curveAnchorX, y: curveAnchorY, displaced: false };

      const endDx = tNode.x - cx;
      const endDy = tNode.y - cy;
      const endDist = Math.hypot(endDx, endDy) || 1;
      const endX = tNode.x - (endDx / endDist) * (NODE_RADIUS + 7);
      const endY = tNode.y - (endDy / endDist) * (NODE_RADIUS + 7);

      const startDx = cx - sNode.x;
      const startDy = cy - sNode.y;
      const startDist = Math.hypot(startDx, startDy) || 1;
      const startX = sNode.x + (startDx / startDist) * (NODE_RADIUS + 4);
      const startY = sNode.y + (startDy / startDist) * (NODE_RADIUS + 4);

      return {
        path,
        idx,
        startX,
        startY,
        cx,
        cy,
        endX,
        endY,
        curveMidX: curveAnchorX,
        curveMidY: curveAnchorY,
        badgeX: badgePos.x,
        badgeY: badgePos.y,
        badgeW,
        badgeH,
        badgeText: fullBadgeText,
        compactText: badgeText,
        showBadge,
        isFocusedArc,
        displaced: badgePos.displaced,
      };
    });

    return { nodeLabels, directPlaced, indirectPlaced };
  }, [
    filteredNodes,
    relations,
    indirectPaths,
    showIndirect,
    showAllHopBadges,
    nodeById,
    activeNodeIds,
    pathStart,
    pathEnd,
    selectedEntityId,
    hoveredNodeId,
    hoveredIndirectIdx,
    dsctHighlightedEdgeSet,
  ]);

  const filterCategories: Array<{ id: string; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'person', label: 'Person' },
    { id: 'device', label: 'Device' },
    { id: 'file', label: 'File' },
    { id: 'account', label: 'Account' },
    { id: 'event', label: 'Event' },
    { id: 'ip', label: 'IP' },
  ];

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 select-none overflow-hidden relative">
      {/* Uniform-Height Filter Strip & Path Finder */}
      <div className="px-5 py-2.5 bg-[#0D131F] border-b border-[#1C2636] flex flex-wrap items-center justify-between gap-2.5 z-10 shrink-0">
        {/* Left: Search Input + Category Segmented Filter */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Search Input (h-9) */}
          <div className="relative flex items-center h-9 w-52 sm:w-60 bg-[#080C14] border border-[#1C2636] focus-within:border-indigo-500 rounded-lg transition-colors">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 pointer-events-none" />
            <input
              type="text"
              placeholder="Search entities or IDs..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-full bg-transparent pl-8 pr-7 text-xs text-slate-200 placeholder-slate-500 focus:outline-none"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2 text-slate-500 hover:text-slate-200 p-0.5"
                title="Clear entity search"
                aria-label="Clear search"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {/* Category Filter Chips (uniform h-9 container, h-7 buttons) */}
          <div
            role="group"
            aria-label="Filter evidence entities by category"
            className="inline-flex items-center h-9 bg-[#080C14] border border-[#1C2636] rounded-lg p-1 gap-0.5 overflow-x-auto max-w-full scrollbar-none"
          >
            {filterCategories.map((cat) => {
              const active = filterType === cat.id;
              return (
                <button
                  key={cat.id}
                  onClick={() => setFilterType(cat.id)}
                  title={
                    cat.id === 'all'
                      ? 'Show all evidence entity categories'
                      : `Filter graph to ${cat.label} entities`
                  }
                  className={`h-7 px-2.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-[#1A2438] text-white border border-[#2E3F5C]'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-[#121A29] border border-transparent'
                  }`}
                >
                  {cat.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Right: Source-to-Target Path Selector + Indirect Closure Toggle + Quick Add/Link */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Source-to-Target Path Selector (h-9) */}
          <div className="inline-flex items-center h-9 gap-1.5 px-2.5 bg-[#080C14] border border-[#1C2636] rounded-lg text-xs">
            <Route className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
            <span className="text-slate-500 font-medium whitespace-nowrap">Path</span>
            <select
              aria-label="Source entity"
              value={pathStart}
              onChange={(e) => {
                const next = e.target.value;
                setPathStart(next);
                if (next && filterType !== 'all') {
                  const chosen = entities.find((ent) => ent.id === next);
                  if (chosen && chosen.type !== filterType) setFilterType('all');
                }
              }}
              title={
                pathStart
                  ? `Source entity: ${entities.find((e) => e.id === pathStart)?.name || pathStart}`
                  : 'Select source entity for shortest evidentiary path'
              }
              className="h-7 bg-[#0D131F] border border-[#1C2636] rounded px-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500 max-w-[148px] cursor-pointer"
            >
              <option value="" className="bg-[#0D131F] text-slate-400">
                Source...
              </option>
              {entities.map((e) => (
                <option key={e.id} value={e.id} className="bg-[#0D131F] text-slate-200">
                  {e.name} [{TYPE_CONFIG[e.type]?.shortLabel || e.type}]
                </option>
              ))}
            </select>
            <ArrowRight className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <select
              aria-label="Target entity"
              value={pathEnd}
              onChange={(e) => {
                const next = e.target.value;
                setPathEnd(next);
                if (next && filterType !== 'all') {
                  const chosen = entities.find((ent) => ent.id === next);
                  if (chosen && chosen.type !== filterType) setFilterType('all');
                }
              }}
              title={
                pathEnd
                  ? `Target entity: ${entities.find((e) => e.id === pathEnd)?.name || pathEnd}`
                  : 'Select target entity for shortest evidentiary path'
              }
              className="h-7 bg-[#0D131F] border border-[#1C2636] rounded px-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500 max-w-[148px] cursor-pointer"
            >
              <option value="" className="bg-[#0D131F] text-slate-400">
                Target...
              </option>
              {entities.map((e) => (
                <option key={e.id} value={e.id} className="bg-[#0D131F] text-slate-200">
                  {e.name} [{TYPE_CONFIG[e.type]?.shortLabel || e.type}]
                </option>
              ))}
            </select>
            {(pathStart || pathEnd) && (
              <button
                onClick={() => {
                  setPathStart('');
                  setPathEnd('');
                }}
                className="h-6 w-6 rounded flex items-center justify-center text-slate-400 hover:text-white hover:bg-[#1A2438] transition-colors"
                title="Clear path highlight"
                aria-label="Clear path highlight"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {/* Quick Add Person/Device Entity & Connect Path Controls */}
          {(onAddEntity || onAddRelation) && (
            <div className="inline-flex items-center h-9 rounded-lg border border-[#1C2636] bg-[#080C14] overflow-hidden">
              {onAddEntity && (
                <button
                  type="button"
                  onClick={() => openQuickEntityComposer('person')}
                  className="inline-flex items-center h-full gap-1.5 px-2.5 text-xs font-medium text-slate-200 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap"
                  title="Add a new Person, Device, or other evidence entity (with optional initial path)"
                >
                  <Plus className="w-3.5 h-3.5 text-amber-400" />
                  <span>Add Entity</span>
                </button>
              )}
              {onAddRelation && entities.length > 1 && (
                <button
                  type="button"
                  onClick={() => openQuickLinkComposer(pathStart || selectedEntityId || undefined, pathEnd || undefined)}
                  className={`inline-flex items-center h-full gap-1.5 px-2.5 text-xs font-medium text-cyan-200 hover:text-white hover:bg-[#141E30] transition-colors whitespace-nowrap ${
                    onAddEntity ? 'border-l border-[#1C2636]' : ''
                  }`}
                  title="Connect two entities with a directed forensic relationship edge"
                >
                  <Link2 className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Connect Path</span>
                </button>
              )}
            </div>
          )}

          {/* Toggle Transitive Closure Links (h-9) + Smart/All Hop Label Mode */}
          <div className="inline-flex items-center h-9 rounded-lg border border-[#1C2636] bg-[#080C14] overflow-hidden">
            <button
              onClick={() => setShowIndirect((v) => !v)}
              className={`inline-flex items-center h-full gap-1.5 px-3 text-xs font-medium transition-colors whitespace-nowrap ${
                showIndirect
                  ? 'bg-[#18152C] text-violet-200 hover:bg-[#1f1b38]'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="Toggle Warshall R⁺ transitive closure arcs"
            >
              <Eye className={`w-3.5 h-3.5 ${showIndirect ? 'text-violet-400' : 'text-slate-500'}`} />
              <span>Indirect R⁺</span>
              <span className="font-mono tabular-nums text-[11px] text-slate-400">
                ({indirectPaths.length})
              </span>
            </button>
            {showIndirect && indirectPaths.length > 4 && (
              <button
                onClick={() => setShowAllHopBadges((v) => !v)}
                className={`h-full px-2.5 border-l border-[#1C2636] text-[11px] font-mono transition-colors whitespace-nowrap ${
                  showAllHopBadges
                    ? 'bg-violet-950/60 text-violet-200'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-[#121A29]'
                }`}
                title={
                  showAllHopBadges
                    ? 'Showing every +N hops badge simultaneously (click for Smart decluttered view)'
                    : 'Smart mode: declutters overlapping hop badges (hover or select any node/arc to inspect)'
                }
              >
                {showAllHopBadges ? 'All Labels' : 'Smart Labels'}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Graph Canvas Viewport */}
      <div
        ref={containerRef}
        id="graph-canvas"
        onPointerDown={handleCanvasPointerDown}
        onPointerMove={handleCanvasPointerMove}
        onPointerUp={handleCanvasPointerUp}
        onPointerCancel={handleCanvasPointerUp}
        onWheel={handleWheelZoom}
        className={`flex-1 w-full h-full relative overflow-hidden bg-[#080C14] bg-[radial-gradient(#172135_1px,transparent_1px)] [background-size:24px_24px] ${
          draggingNodeId ? 'cursor-grabbing' : isPanning ? 'cursor-grabbing' : 'cursor-grab'
        }`}
      >
        <svg className="w-full h-full absolute inset-0">
          <defs>
            <marker
              id="arrow-direct"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#64748b" />
            </marker>

            <marker
              id="arrow-highlight"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#38bdf8" />
            </marker>

            <marker
              id="arrow-indirect"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="6.5"
              markerHeight="6.5"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#a78bfa" />
            </marker>

            <marker
              id="arrow-indirect-active"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#c4b5fd" />
            </marker>
          </defs>

          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* Layer 1: Indirect Transitive Closure Arcs (R+) */}
            {labelGeometry.indirectPlaced.map((item) => {
              const {
                path,
                idx,
                startX,
                startY,
                cx,
                cy,
                endX,
                endY,
                curveMidX,
                curveMidY,
                badgeX,
                badgeY,
                badgeW,
                badgeH,
                badgeText,
                showBadge,
                isFocusedArc,
                displaced,
              } = item;

              const pairKey = `${path.source}->${path.target}`;
              const isExactMatch = pathStart === path.source && pathEnd === path.target;
              const isDsctEdgeMatch = dsctHighlightedEdgeSet.has(pairKey);
              const isHovered = hoveredIndirectIdx === idx;
              const dimmed =
                (isPathHighlightActive && !isExactMatch) ||
                (!isPathHighlightActive && isDsctOverlayActive && !isDsctEdgeMatch && !isHovered);

              return (
                <g
                  key={`ind-${idx}`}
                  style={{ opacity: dimmed ? 0.1 : isFocusedArc || isDsctEdgeMatch ? 1 : 0.72 }}
                  className="transition-opacity duration-200"
                  onMouseEnter={() => setHoveredIndirectIdx(idx)}
                  onMouseLeave={() => setHoveredIndirectIdx((cur) => (cur === idx ? null : cur))}
                >
                  {/* Wide invisible hit target for easy hover inspection */}
                  <path
                    d={`M ${startX} ${startY} Q ${cx} ${cy} ${endX} ${endY}`}
                    fill="none"
                    stroke="transparent"
                    strokeWidth="12"
                    data-graph-interactive="true"
                    className="cursor-pointer"
                    onClick={(e) => {
                      e.stopPropagation();
                      setPathStart(path.source);
                      setPathEnd(path.target);
                    }}
                  />
                  <path
                    d={`M ${startX} ${startY} Q ${cx} ${cy} ${endX} ${endY}`}
                    fill="none"
                    stroke={isExactMatch || isDsctEdgeMatch || isHovered ? '#c4b5fd' : '#8b5cf6'}
                    strokeWidth={isExactMatch || isDsctEdgeMatch || isHovered ? 2.4 : isFocusedArc ? 1.7 : 1.15}
                    strokeDasharray="5 4"
                    strokeOpacity={isExactMatch || isDsctEdgeMatch || isHovered ? 0.96 : isFocusedArc ? 0.72 : 0.34}
                    markerEnd={
                      isExactMatch || isDsctEdgeMatch || isHovered
                        ? 'url(#arrow-indirect-active)'
                        : 'url(#arrow-indirect)'
                    }
                  />
                  {showBadge && displaced && (
                    <line
                      x1={curveMidX}
                      y1={curveMidY}
                      x2={badgeX}
                      y2={badgeY}
                      stroke="#7c3aed"
                      strokeWidth="1"
                      strokeDasharray="2 2"
                      strokeOpacity="0.45"
                    />
                  )}
                  {showBadge && (
                    <g
                      transform={`translate(${badgeX}, ${badgeY})`}
                      data-graph-interactive="true"
                      className="cursor-pointer"
                      onClick={(e) => {
                        e.stopPropagation();
                        setPathStart(path.source);
                        setPathEnd(path.target);
                      }}
                    >
                      <title>{`${path.source} → ${path.target} (${badgeText}): ${path.path.join(' → ')}`}</title>
                      <rect
                        x={-badgeW / 2}
                        y={-badgeH / 2}
                        width={badgeW}
                        height={badgeH}
                        rx="5"
                        fill={isExactMatch || isDsctEdgeMatch || isHovered ? '#2e1065' : '#141028'}
                        stroke={isExactMatch || isDsctEdgeMatch || isHovered ? '#c4b5fd' : '#6d28d9'}
                        strokeWidth={isExactMatch || isDsctEdgeMatch || isHovered ? 1.35 : 1}
                      />
                      <text
                        x="0"
                        y="0.5"
                        textAnchor="middle"
                        dominantBaseline="middle"
                        className="text-[10px] fill-violet-200 font-mono tabular-nums font-semibold pointer-events-none"
                      >
                        {badgeText}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* Layer 2: Direct Evidence Relations */}
            {labelGeometry.directPlaced.map((item) => {
              const { rel, x1, y1, x2, y2, mx, my, chipX, chipY, chipW, chipH, displaced } = item;

              const onActivePath = Boolean(activePath?.found && activePath.edgeIds.has(rel.id));
              const connectedToSelected =
                !isPathHighlightActive &&
                (selectedEntityId === rel.source || selectedEntityId === rel.target);
              const highlighted = onActivePath || connectedToSelected;
              const dimmed = isPathHighlightActive && !onActivePath;

              return (
                <g
                  key={rel.id}
                  style={{ opacity: dimmed ? 0.16 : 1 }}
                  className="transition-opacity duration-200"
                >
                  <line
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={highlighted ? '#38bdf8' : '#475569'}
                    strokeWidth={highlighted ? 2.5 : 1.5}
                    markerEnd={highlighted ? 'url(#arrow-highlight)' : 'url(#arrow-direct)'}
                  />
                  {displaced && (
                    <line
                      x1={mx}
                      y1={my}
                      x2={chipX}
                      y2={chipY}
                      stroke={highlighted ? '#38bdf8' : '#475569'}
                      strokeWidth="1"
                      strokeDasharray="2 2"
                      strokeOpacity="0.55"
                    />
                  )}
                  <g transform={`translate(${chipX}, ${chipY})`}>
                    <rect
                      x={-chipW / 2}
                      y={-chipH / 2}
                      width={chipW}
                      height={chipH}
                      rx="5"
                      fill={highlighted ? '#0c233a' : '#0D131F'}
                      stroke={highlighted ? '#38bdf8' : '#263449'}
                      strokeWidth={highlighted ? 1.25 : 1}
                    />
                    <text
                      x="0"
                      y="0.5"
                      textAnchor="middle"
                      dominantBaseline="middle"
                      className={`text-[10px] font-mono pointer-events-none ${
                        highlighted ? 'fill-sky-200 font-semibold' : 'fill-slate-300'
                      }`}
                    >
                      {rel.label}
                    </text>
                  </g>
                </g>
              );
            })}

            {/* Layer 3: Entity Nodes */}
            {filteredNodes.map((n) => {
              const isSelected = selectedEntityId === n.id;
              const stepOrder = pathNodeOrder.get(n.id);
              const isOnPath = stepOrder !== undefined;
              const isEndpoint = pathStart === n.id || pathEnd === n.id;
              const isDsctMatched = dsctHighlightedNodeSet.has(n.id);
              const clusterInfo = dsctNodeClusterMap.get(n.id);
              const dimmed =
                (isPathHighlightActive && !isOnPath) ||
                (!isPathHighlightActive && isDsctOverlayActive && !isDsctMatched && !clusterInfo);
              const cfg = TYPE_CONFIG[n.type] || TYPE_CONFIG.file;
              const IconComp = cfg.icon;
              const labelMeta = labelGeometry.nodeLabels.get(n.id) || {
                width: Math.max(76, n.name.length * 6.9 + 20),
                text: n.name,
              };

              const ringStroke = clusterInfo
                ? clusterInfo.color
                : isOnPath || isEndpoint
                ? '#818cf8'
                : isDsctMatched
                ? '#22d3ee'
                : '#38bdf8';

              return (
                <g
                  key={n.id}
                  data-graph-interactive="true"
                  transform={`translate(${n.x}, ${n.y})`}
                  style={{ opacity: dimmed ? 0.18 : 1 }}
                  className="cursor-grab active:cursor-grabbing group transition-opacity duration-200"
                  onPointerDown={(e) => handleNodePointerDown(e, n)}
                  onMouseEnter={() => setHoveredNodeId(n.id)}
                  onMouseLeave={() => setHoveredNodeId((cur) => (cur === n.id ? null : cur))}
                >
                  <title>{`${n.name} (${n.id}) · ${cfg.label}`}</title>
                  {/* Selection / Active Path / DSCT Overlay Ring */}
                  {(isSelected || isOnPath || isEndpoint || isDsctMatched || clusterInfo) && (
                    <circle
                      r={NODE_RADIUS + 8}
                      fill="none"
                      stroke={ringStroke}
                      strokeWidth={clusterInfo || isDsctMatched ? 2.1 : 1.75}
                      strokeDasharray={clusterInfo ? undefined : '4 3'}
                      opacity="0.95"
                    />
                  )}

                  {/* Node Core */}
                  <circle
                    r={NODE_RADIUS}
                    fill="#0D131F"
                    stroke={
                      clusterInfo
                        ? clusterInfo.color
                        : isSelected
                        ? '#38bdf8'
                        : isOnPath
                        ? '#818cf8'
                        : isDsctMatched
                        ? '#22d3ee'
                        : cfg.stroke
                    }
                    strokeWidth={isSelected || isOnPath || isDsctMatched || clusterInfo ? 2.6 : 1.9}
                  />

                  {/* Entity Category Icon */}
                  <foreignObject x="-10" y="-10" width="20" height="20" className="pointer-events-none">
                    <div className={`w-full h-full flex items-center justify-center ${cfg.color}`}>
                      <IconComp className="w-4 h-4" />
                    </div>
                  </foreignObject>

                  {/* Path Step Number Badge (1, 2, 3...) */}
                  {stepOrder !== undefined && (
                    <g transform={`translate(${NODE_RADIUS - 2}, ${-NODE_RADIUS + 2})`}>
                      <circle r="9" fill="#4f46e5" stroke="#080C14" strokeWidth="1.5" />
                      <text
                        x="0"
                        y="0.5"
                        textAnchor="middle"
                        dominantBaseline="middle"
                        className="text-[10px] fill-white font-mono tabular-nums font-bold pointer-events-none"
                      >
                        {stepOrder}
                      </text>
                    </g>
                  )}

                  {/* DSCT Equivalence Cluster Pill */}
                  {clusterInfo && stepOrder === undefined && (
                    <g transform={`translate(${NODE_RADIUS + 2}, ${-NODE_RADIUS + 2})`}>
                      <rect
                        x="-16"
                        y="-8"
                        width="32"
                        height="16"
                        rx="4"
                        fill="#080C14"
                        stroke={clusterInfo.color}
                        strokeWidth="1.2"
                      />
                      <text
                        x="0"
                        y="0.5"
                        textAnchor="middle"
                        dominantBaseline="middle"
                        fill={clusterInfo.color}
                        className="text-[9px] font-mono font-bold pointer-events-none"
                      >
                        {clusterInfo.label}
                      </text>
                    </g>
                  )}

                  {/* Non-Clipping Entity Label Plate */}
                  <g transform="translate(0, 41)">
                    <rect
                      x={-labelMeta.width / 2}
                      y="-11"
                      width={labelMeta.width}
                      height="22"
                      rx="5"
                      fill="#0B101B"
                      stroke={
                        clusterInfo
                          ? clusterInfo.color
                          : isSelected || isOnPath
                          ? '#4f46e5'
                          : isDsctMatched
                          ? '#0891b2'
                          : '#1E2A3D'
                      }
                      strokeWidth="1"
                      className="group-hover:stroke-slate-500 transition-colors"
                    />
                    <text
                      x="0"
                      y="0.5"
                      textAnchor="middle"
                      dominantBaseline="middle"
                      className="text-[11px] fill-slate-100 font-sans font-medium pointer-events-none"
                    >
                      {labelMeta.text}
                    </text>
                  </g>
                </g>
              );
            })}
          </g>
        </svg>

        {/* Active DSCT Module Graph Highlight Banner (Clears top-left zoom toolbar on narrow panes) */}
        {dsctHighlight && (
          <div
            data-graph-interactive="true"
            className="absolute top-16 xl:top-4 left-4 right-4 sm:left-1/2 sm:right-auto sm:-translate-x-1/2 z-20 max-w-xl sm:w-[min(36rem,calc(100%-2rem))] xl:w-[min(36rem,calc(100%-560px))] bg-[#0D131F]/95 border border-indigo-500/50 rounded-xl px-3.5 py-2 shadow-2xl backdrop-blur-md flex items-center gap-3 text-xs"
          >
            <span className="px-2 py-0.5 rounded bg-indigo-950/90 border border-indigo-700/70 font-mono text-[10px] font-semibold text-indigo-300 shrink-0">
              {dsctHighlight.unit}
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="font-semibold text-white truncate" title={dsctHighlight.title}>
                  {dsctHighlight.title}
                </span>
                <span className="font-mono text-[10px] text-slate-400 shrink-0">
                  ({dsctHighlight.nodeIds.length} nodes)
                </span>
              </div>
              <p className="text-[11px] text-slate-400 truncate mt-0.5" title={dsctHighlight.subtitle}>
                {dsctHighlight.subtitle}
              </p>
            </div>
            {onClearDsctHighlight && (
              <button
                onClick={onClearDsctHighlight}
                title="Clear active DSCT module graph highlight"
                className="h-7 px-2.5 rounded-lg bg-[#121A29] hover:bg-[#1A253B] border border-[#243247] text-slate-300 hover:text-white text-[11px] font-medium flex items-center gap-1 shrink-0 transition-colors"
              >
                <X className="w-3 h-3" />
                <span>Clear</span>
              </button>
            )}
          </div>
        )}

        {/* Active Shortest Path Callout (Elevates above bottom overlays on narrower panes) */}
        {activePath && (
          <div
            data-graph-interactive="true"
            className="absolute bottom-[74px] xl:bottom-4 left-4 right-4 sm:left-1/2 sm:right-auto sm:-translate-x-1/2 sm:w-[min(38rem,calc(100%-2rem))] xl:w-[min(38rem,calc(100%-640px))] bg-[#0D131F]/95 border border-[#2A3852] rounded-xl px-4 py-2.5 shadow-2xl backdrop-blur-md text-xs flex items-center gap-3 z-20"
          >
            <Route
              className={`w-4 h-4 shrink-0 ${activePath.found ? 'text-indigo-400' : 'text-amber-400'}`}
            />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 font-semibold text-slate-100">
                <span>
                  {activePath.found
                    ? 'Shortest Evidentiary Path Highlighted'
                    : 'No Directed Path Found'}
                </span>
                {activePath.found && (
                  <span className="font-mono tabular-nums text-[11px] text-indigo-300">
                    · {activePath.hops} {activePath.hops === 1 ? 'hop' : 'hops'}
                  </span>
                )}
              </div>
              <p
                className="text-slate-400 mt-0.5 text-[11px] font-mono truncate"
                title={activePath.explanation}
              >
                {activePath.explanation}
              </p>
            </div>
            {activePath.found && onExplainPath && (
              <button
                onClick={() =>
                  onExplainPath({
                    source: pathStart,
                    target: pathEnd,
                    hops: activePath.hops,
                    path: activePath.nodeIds,
                  })
                }
                className="h-7 px-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-[11px] font-medium flex items-center gap-1 shrink-0 transition-colors"
                title="Open grounded plain-language AI explanation for this path"
              >
                <Sparkles className="w-3 h-3" />
                <span>Explain Path</span>
              </button>
            )}
            {!activePath.found && reversePathFound && (
              <button
                type="button"
                onClick={() => {
                  const prevStart = pathStart;
                  setPathStart(pathEnd);
                  setPathEnd(prevStart);
                }}
                className="h-7 px-2.5 rounded-lg bg-[#162033] hover:bg-[#1E2C47] border border-[#2A3B58] text-slate-200 text-[11px] font-medium flex items-center gap-1 shrink-0 transition-colors"
                title="A directed path exists in the reverse direction — click to swap Source and Target"
              >
                <ArrowLeftRight className="w-3 h-3 text-cyan-400" />
                <span>Swap</span>
              </button>
            )}
            {!activePath.found && onAddRelation && (
              <button
                type="button"
                onClick={() => openQuickLinkComposer(pathStart, pathEnd)}
                className="h-7 px-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-[11px] font-medium flex items-center gap-1 shrink-0 transition-colors"
                title={`Connect ${pathStart} directly to ${pathEnd} in SQLite`}
              >
                <Link2 className="w-3 h-3" />
                <span>Link Directly</span>
              </button>
            )}
            <button
              onClick={() => {
                setPathStart('');
                setPathEnd('');
              }}
              className="text-slate-500 hover:text-slate-200 p-1 rounded-md hover:bg-[#162033] shrink-0"
              title="Close path highlight"
              aria-label="Close path callout"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Collapsible Legend Card (Bottom Left — stays compact in narrow panes so lower nodes stay unobstructed) */}
        <div
          data-graph-interactive="true"
          className="absolute bottom-3 left-3 sm:bottom-4 sm:left-4 z-10"
        >
          {isLegendOpen ? (
            <div className="bg-[#0D131F]/95 border border-[#1C2636] rounded-xl p-3 backdrop-blur-md shadow-xl text-xs max-w-[236px]">
              <div className="flex items-center justify-between gap-2 mb-2">
                <span className="text-[11px] font-semibold text-slate-300">
                  Evidence Entity Sets
                </span>
                <button
                  type="button"
                  onClick={() => setIsLegendOpen(false)}
                  className="h-5 w-5 rounded flex items-center justify-center text-slate-400 hover:text-white hover:bg-[#162033] transition-colors"
                  title="Collapse legend"
                  aria-label="Collapse legend"
                >
                  <X className="w-3 h-3" />
                </button>
              </div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
                {Object.entries(TYPE_CONFIG).map(([k, cfg]) => {
                  const Icon = cfg.icon;
                  return (
                    <div key={k} className="flex items-center gap-1.5 text-slate-300 text-[11px]">
                      <Icon className={`w-3.5 h-3.5 ${cfg.color} shrink-0`} />
                      <span>{cfg.label}</span>
                    </div>
                  );
                })}
              </div>
              <div className="mt-2 pt-2 border-t border-[#1C2636] text-[11px] text-slate-400 space-y-1">
                <div className="flex items-center gap-2">
                  <span className="w-4 h-0.5 bg-slate-500 inline-block" />
                  <span>Direct Relation (<span className="font-mono text-slate-300">Mᵣ</span>)</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-4 h-0 border-b border-dashed border-violet-400 inline-block" />
                  <span>Transitive Closure (<span className="font-mono text-violet-300">R⁺</span>)</span>
                </div>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setIsLegendOpen(true)}
              className="h-8 px-2.5 rounded-lg bg-[#0D131F]/95 hover:bg-[#141E30] border border-[#243247] text-[11px] font-medium text-slate-300 hover:text-white shadow-xl backdrop-blur-md flex items-center gap-1.5 transition-colors whitespace-nowrap"
              title="Show evidence entity & relation legend"
              aria-label="Show graph legend"
            >
              <Layers className="w-3.5 h-3.5 text-indigo-400" />
              <span>Legend</span>
            </button>
          )}
        </div>

        {/* Cohesive Floating Canvas Toolbar (Top Left) */}
        <div
          data-graph-interactive="true"
          className="absolute top-3 left-3 sm:top-4 sm:left-4 z-10 flex items-center bg-[#0D131F]/95 border border-[#243247] rounded-xl p-1 shadow-2xl backdrop-blur-md gap-0.5"
          aria-label="Graph viewport controls"
        >
          <button
            onClick={() => {
              hasUserAdjustedViewportRef.current = true;
              setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))));
            }}
            className="h-8 w-8 rounded-lg flex items-center justify-center text-slate-300 hover:text-white hover:bg-[#162033] transition-colors"
            title="Zoom Out"
            aria-label="Zoom Out"
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <span
            className="font-mono tabular-nums text-[11px] text-slate-300 w-12 text-center select-none"
            title={`Current canvas zoom: ${Math.round(zoom * 100)}%`}
          >
            {Math.round(zoom * 100)}%
          </span>
          <button
            onClick={() => {
              hasUserAdjustedViewportRef.current = true;
              setZoom((z) => Math.min(2.4, Number((z + 0.15).toFixed(2))));
            }}
            className="h-8 w-8 rounded-lg flex items-center justify-center text-slate-300 hover:text-white hover:bg-[#162033] transition-colors"
            title="Zoom In"
            aria-label="Zoom In"
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
          <span className="h-4 w-px bg-[#1C2636] mx-1" aria-hidden="true" />
          <button
            onClick={() => {
              hasUserAdjustedViewportRef.current = false;
              fitToView(filteredNodes.length > 0 ? filteredNodes : nodes);
            }}
            className="h-8 px-2.5 rounded-lg flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white hover:bg-[#162033] transition-colors whitespace-nowrap"
            title="Fit Graph to Viewport"
          >
            <Maximize2 className="w-3.5 h-3.5 text-slate-400" />
            <span>Fit</span>
          </button>
          <button
            onClick={handleResetLayout}
            className="h-8 px-2.5 rounded-lg flex items-center gap-1.5 text-xs font-medium text-slate-300 hover:text-white hover:bg-[#162033] transition-colors whitespace-nowrap"
            title="Reset Node Layout"
          >
            <RotateCcw className="w-3.5 h-3.5 text-slate-400" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Selected Entity Inspector Drawer (Right) */}
      {selectedEntity && (
        <aside className="absolute top-16 right-4 bottom-20 w-80 bg-[#0D131F]/95 border border-[#243247] rounded-xl shadow-2xl p-4 flex flex-col z-20 backdrop-blur-md overflow-y-auto">
          <div className="flex items-start justify-between pb-3 border-b border-[#1C2636]">
            <div className="min-w-0 pr-2">
              <div
                className="text-[11px] font-mono tabular-nums text-cyan-400 truncate"
                title={selectedEntity.id}
              >
                {selectedEntity.id}
              </div>
              <h3 className="text-sm font-semibold text-white mt-0.5 leading-snug">
                {selectedEntity.name}
              </h3>
            </div>
            <button
              onClick={() => onSelectEntity(null)}
              className="text-slate-400 hover:text-white p-1 rounded-md hover:bg-[#162033] shrink-0"
              title="Close entity inspector"
              aria-label="Close entity inspector"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Quick Path Endpoint & Direct Link Actions */}
          <div className="space-y-2 pt-3 pb-3 border-b border-[#1C2636]">
            <div className="grid grid-cols-2 gap-2">
              <button
                onClick={() => setPathStart(selectedEntity.id)}
                title={`Set ${selectedEntity.name} as shortest-path source`}
                className="h-8 px-2.5 rounded-lg bg-[#121A29] hover:bg-[#1A2438] border border-[#1C2636] text-xs font-medium text-slate-200 flex items-center justify-center gap-1.5 transition-colors"
              >
                <Crosshair className="w-3.5 h-3.5 text-indigo-400" />
                <span>Set Source</span>
              </button>
              <button
                onClick={() => setPathEnd(selectedEntity.id)}
                title={`Set ${selectedEntity.name} as shortest-path target`}
                className="h-8 px-2.5 rounded-lg bg-[#121A29] hover:bg-[#1A2438] border border-[#1C2636] text-xs font-medium text-slate-200 flex items-center justify-center gap-1.5 transition-colors"
              >
                <Route className="w-3.5 h-3.5 text-sky-400" />
                <span>Set Target</span>
              </button>
            </div>
            {onAddRelation && entities.length > 1 && (
              <button
                type="button"
                onClick={() => openQuickLinkComposer(selectedEntity.id)}
                title={`Add a directed relationship edge starting from or arriving at ${selectedEntity.name}`}
                className="w-full h-8 px-3 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/35 border border-indigo-500/50 text-indigo-200 hover:text-white text-xs font-medium flex items-center justify-center gap-1.5 transition-colors"
              >
                <Link2 className="w-3.5 h-3.5 text-indigo-400" />
                <span>Connect Path from/to Node</span>
              </button>
            )}
          </div>

          <div className="mt-3 space-y-4 text-xs">
            <div className="flex items-center gap-2 text-slate-400">
              <span className="capitalize text-slate-200 font-medium">{selectedEntity.type}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono text-slate-400">
                Set {selectedEntity.type.toUpperCase().slice(0, 1)}
              </span>
            </div>

            {selectedEntity.description && (
              <div>
                <div className="text-slate-400 font-medium mb-1">Investigation Notes</div>
                <p className="text-slate-300 leading-relaxed bg-[#080C14] p-3 rounded-lg border border-[#1C2636]">
                  {selectedEntity.description}
                </p>
              </div>
            )}

            {/* Direct Outgoing Relations */}
            <div>
              <div className="flex items-center justify-between text-slate-400 font-medium mb-1.5">
                <span>Direct Outgoing Edges</span>
                <span className="font-mono tabular-nums text-slate-500">
                  {entityConnections.outgoing.length}
                </span>
              </div>
              {entityConnections.outgoing.length === 0 ? (
                <p className="text-slate-500 text-[11px] italic">No outgoing direct relations</p>
              ) : (
                <div className="space-y-1.5">
                  {entityConnections.outgoing.map((r) => (
                    <div
                      key={r.id}
                      className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-[#080C14] border border-[#1C2636]"
                    >
                      <span className="font-mono text-cyan-400">{r.label}</span>
                      <span className="font-mono text-slate-200 truncate">→ {r.target}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Direct Incoming Relations */}
            <div>
              <div className="flex items-center justify-between text-slate-400 font-medium mb-1.5">
                <span>Direct Incoming Edges</span>
                <span className="font-mono tabular-nums text-slate-500">
                  {entityConnections.incoming.length}
                </span>
              </div>
              {entityConnections.incoming.length === 0 ? (
                <p className="text-slate-500 text-[11px] italic">No incoming direct relations</p>
              ) : (
                <div className="space-y-1.5">
                  {entityConnections.incoming.map((r) => (
                    <div
                      key={r.id}
                      className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-[#080C14] border border-[#1C2636]"
                    >
                      <span className="font-mono text-slate-200 truncate">{r.source} →</span>
                      <span className="font-mono text-cyan-400">{r.label}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Indirect Transitive Connections Reached */}
            <div>
              <div className="flex items-center justify-between text-violet-300 font-medium mb-1.5">
                <span>Transitive Inferences (R⁺)</span>
                <span className="font-mono tabular-nums text-violet-400">
                  {entityConnections.indirect.length}
                </span>
              </div>
              {entityConnections.indirect.length === 0 ? (
                <p className="text-slate-500 text-[11px] italic">No multi-hop indirect links found</p>
              ) : (
                <div className="space-y-1.5 max-h-44 overflow-y-auto pr-0.5">
                  {entityConnections.indirect.map((p, idx) => (
                    <button
                      type="button"
                      key={idx}
                      onClick={() => {
                        setPathStart(p.source);
                        setPathEnd(p.target);
                      }}
                      title={`Highlight ${p.hops}-hop path: ${p.path.join(' → ')}`}
                      className="w-full text-left p-2.5 rounded-lg bg-[#121024] border border-violet-800/40 hover:border-violet-500/70 transition-colors"
                    >
                      <div className="flex items-center justify-between text-violet-200 font-medium">
                        <span className="font-mono truncate" title={`${p.source} → ${p.target}`}>
                          {p.source === selectedEntity.id ? `→ ${p.target}` : `${p.source} →`}
                        </span>
                        <span className="font-mono tabular-nums text-[10px] text-violet-400 shrink-0 ml-2">
                          +{p.hops} hops
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-400 font-mono mt-1 truncate">
                        {p.path.join(' → ')}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Metadata Attributes */}
            {selectedEntity.metadata && Object.keys(selectedEntity.metadata).length > 0 && (
              <div>
                <div className="text-slate-400 font-medium mb-1.5">Forensic Metadata</div>
                <div className="bg-[#080C14] p-2.5 rounded-lg border border-[#1C2636] space-y-1.5 font-mono tabular-nums text-[11px]">
                  {Object.entries(selectedEntity.metadata).map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2 text-slate-300">
                      <span className="text-slate-500">{k}</span>
                      <span className="text-slate-200 truncate max-w-[160px]" title={String(v)}>
                        {v}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </aside>
      )}

      {/* Quick Add Entity (+ Optional Initial Path) Modal */}
      {showQuickEntityModal && (
        <div
          data-graph-interactive="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4 select-text"
        >
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 max-w-lg w-full max-h-[90vh] overflow-y-auto shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
              <h3 className="font-semibold text-white text-base">
                Add Evidence Entity & Connect Path
              </h3>
              <button
                type="button"
                onClick={() => setShowQuickEntityModal(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {quickEntError && (
              <div className="px-3 py-2 rounded-lg bg-rose-950/45 border border-rose-700/60 text-xs text-rose-200 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{quickEntError}</span>
              </div>
            )}

            <form onSubmit={handleQuickEntitySubmit} className="space-y-3.5 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Entity Category (DSCT Set)</label>
                <div className="grid grid-cols-3 sm:grid-cols-6 gap-1.5">
                  {(['person', 'device', 'file', 'account', 'event', 'ip'] as EntityType[]).map((t) => {
                    const cfg = TYPE_CONFIG[t];
                    const active = quickEntType === t;
                    return (
                      <button
                        key={t}
                        type="button"
                        onClick={() => {
                          setQuickEntType(t);
                          setQuickLinkPredicate(GRAPH_PREDICATE_PRESETS[t][0] || 'accessed');
                        }}
                        className={`h-8 px-2 rounded-lg text-[11px] font-medium border transition-colors ${
                          active
                            ? 'bg-[#1A2438] border-indigo-500/70 text-white'
                            : 'bg-[#080C14] border-[#1C2636] text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {cfg.shortLabel}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-medium mb-1.5">Unique ID</label>
                  <input
                    type="text"
                    placeholder={quickEntType === 'device' ? 'e.g., Workstation_02' : 'e.g., Person_C'}
                    value={quickEntId}
                    onChange={(e) => setQuickEntId(e.target.value)}
                    required
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 font-medium mb-1.5">Display Name</label>
                  <input
                    type="text"
                    placeholder={quickEntType === 'device' ? 'e.g., MacBook Pro CFO-02' : 'e.g., Person C (Charlie)'}
                    value={quickEntName}
                    onChange={(e) => setQuickEntName(e.target.value)}
                    required
                    className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Notes (Optional)</label>
                <input
                  type="text"
                  placeholder="Role, hostname, IP, badge, or observed behavior..."
                  value={quickEntDesc}
                  onChange={(e) => setQuickEntDesc(e.target.value)}
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                />
              </div>

              {entities.length > 0 && (
                <div className="rounded-lg border border-[#1C2636] bg-[#080C14] p-3 space-y-2.5">
                  <label className="flex items-center justify-between gap-2 cursor-pointer select-none">
                    <span className="flex items-center gap-2 font-medium text-indigo-200">
                      <Link2 className="w-3.5 h-3.5 text-indigo-400" />
                      <span>Connect into a directed path immediately</span>
                    </span>
                    <input
                      type="checkbox"
                      checked={quickLinkEnabled}
                      onChange={(e) => setQuickLinkEnabled(e.target.checked)}
                      className="rounded border-slate-600 bg-[#0D131F] text-indigo-500 focus:ring-indigo-500"
                    />
                  </label>

                  {quickLinkEnabled && (
                    <div className="space-y-2.5 pt-2 border-t border-[#162032]">
                      <div className="grid grid-cols-2 gap-1.5">
                        <button
                          type="button"
                          onClick={() => setQuickLinkDirection('outgoing')}
                          className={`h-8 px-2 rounded-md text-[11px] font-medium border transition-colors ${
                            quickLinkDirection === 'outgoing'
                              ? 'bg-[#1A2438] border-indigo-500/60 text-white'
                              : 'bg-[#0D131F] border-[#1C2636] text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          New {TYPE_CONFIG[quickEntType].shortLabel} → Existing
                        </button>
                        <button
                          type="button"
                          onClick={() => setQuickLinkDirection('incoming')}
                          className={`h-8 px-2 rounded-md text-[11px] font-medium border transition-colors ${
                            quickLinkDirection === 'incoming'
                              ? 'bg-[#1A2438] border-indigo-500/60 text-white'
                              : 'bg-[#0D131F] border-[#1C2636] text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          Existing → New {TYPE_CONFIG[quickEntType].shortLabel}
                        </button>
                      </div>

                      <div>
                        <label className="block text-slate-400 mb-1">
                          {quickLinkDirection === 'outgoing' ? 'Target Existing Node (v)' : 'Source Existing Node (u)'}
                        </label>
                        <select
                          value={quickLinkPeerId}
                          onChange={(e) => setQuickLinkPeerId(e.target.value)}
                          className="w-full h-9 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                        >
                          <option value="">Select existing entity...</option>
                          {entities.map((ent) => (
                            <option key={ent.id} value={ent.id}>
                              {ent.name} ({ent.id}) [{TYPE_CONFIG[ent.type]?.shortLabel || ent.type}]
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label className="block text-slate-400 mb-1">Relation Predicate (R)</label>
                        <input
                          type="text"
                          value={quickLinkPredicate}
                          onChange={(e) => setQuickLinkPredicate(e.target.value)}
                          placeholder="e.g., owns, operates, accessed, connected_to"
                          className="w-full h-9 bg-[#0D131F] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                        />
                        <div className="flex flex-wrap gap-1 mt-1.5">
                          {(GRAPH_PREDICATE_PRESETS[quickEntType] || GRAPH_PREDICATE_PRESETS.person).map((preset) => (
                            <button
                              key={preset}
                              type="button"
                              onClick={() => setQuickLinkPredicate(preset)}
                              className={`px-2 py-0.5 rounded font-mono text-[10px] border transition-colors ${
                                quickLinkPredicate === preset
                                  ? 'bg-indigo-600/25 border-indigo-500/60 text-indigo-200'
                                  : 'bg-[#0D131F] border-[#1C2636] text-slate-400 hover:text-slate-200'
                              }`}
                            >
                              {preset}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1C2636]">
                <button
                  type="button"
                  onClick={() => setShowQuickEntityModal(false)}
                  className="h-9 px-3.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#121A29] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={quickSaving}
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white font-medium transition-colors"
                >
                  {quickSaving
                    ? 'Saving...'
                    : quickLinkEnabled && quickLinkPeerId
                    ? 'Save & Connect Path'
                    : 'Save Entity'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Quick Connect Directed Path Modal */}
      {showQuickLinkModal && (
        <div
          data-graph-interactive="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4 select-text"
        >
          <div className="bg-[#0D131F] border border-[#1C2636] rounded-xl p-5 sm:p-6 max-w-md w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1C2636]">
              <h3 className="font-semibold text-white text-base">Connect Directed Path (u → v)</h3>
              <button
                type="button"
                onClick={() => setShowQuickLinkModal(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {quickRelError && (
              <div className="px-3 py-2 rounded-lg bg-rose-950/45 border border-rose-700/60 text-xs text-rose-200 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <span>{quickRelError}</span>
              </div>
            )}

            <form onSubmit={handleQuickLinkSubmit} className="space-y-3.5 text-xs">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-slate-300 font-medium">Source Entity (u)</label>
                  {(quickRelSource || quickRelTarget) && (
                    <button
                      type="button"
                      onClick={() => {
                        const prev = quickRelSource;
                        setQuickRelSource(quickRelTarget);
                        setQuickRelTarget(prev);
                      }}
                      className="text-[11px] font-medium text-indigo-300 hover:text-indigo-200 inline-flex items-center gap-1"
                    >
                      <ArrowLeftRight className="w-3 h-3" />
                      <span>Swap u ↔ v</span>
                    </button>
                  )}
                </div>
                <select
                  value={quickRelSource}
                  onChange={(e) => setQuickRelSource(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="">Select Source Entity...</option>
                  {entities.map((ent) => (
                    <option key={ent.id} value={ent.id}>
                      {ent.name} ({ent.id}) [{TYPE_CONFIG[ent.type]?.shortLabel || ent.type}]
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Relation Predicate (R)</label>
                <input
                  type="text"
                  value={quickRelLabel}
                  onChange={(e) => setQuickRelLabel(e.target.value)}
                  placeholder="e.g., owns, operates, accessed, connected_to"
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 font-mono focus:outline-none"
                />
                <div className="flex flex-wrap gap-1 mt-1.5">
                  {(
                    GRAPH_PREDICATE_PRESETS[
                      entities.find((ent) => ent.id === quickRelSource)?.type || 'person'
                    ] || GRAPH_PREDICATE_PRESETS.person
                  ).map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setQuickRelLabel(preset)}
                      className={`px-2 py-0.5 rounded font-mono text-[10px] border transition-colors ${
                        quickRelLabel === preset
                          ? 'bg-indigo-600/25 border-indigo-500/60 text-indigo-200'
                          : 'bg-[#080C14] border-[#1C2636] text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1.5">Target Entity (v)</label>
                <select
                  value={quickRelTarget}
                  onChange={(e) => setQuickRelTarget(e.target.value)}
                  required
                  className="w-full h-9 bg-[#080C14] border border-[#1C2636] focus:border-indigo-500/70 rounded-lg px-3 text-slate-200 focus:outline-none"
                >
                  <option value="">Select Target Entity...</option>
                  {entities
                    .filter((ent) => ent.id !== quickRelSource)
                    .map((ent) => (
                      <option key={ent.id} value={ent.id}>
                        {ent.name} ({ent.id}) [{TYPE_CONFIG[ent.type]?.shortLabel || ent.type}]
                      </option>
                    ))}
                </select>
              </div>

              <div className="flex justify-end gap-2 pt-3 border-t border-[#1C2636]">
                <button
                  type="button"
                  onClick={() => setShowQuickLinkModal(false)}
                  className="h-9 px-3.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#121A29] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={quickSaving}
                  className="h-9 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white font-medium transition-colors"
                >
                  {quickSaving ? 'Connecting...' : 'Establish Directed Path'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
