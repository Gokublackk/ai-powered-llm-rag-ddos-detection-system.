import { Canvas, useFrame } from "@react-three/fiber";
import { Html, Line, OrbitControls, Sparkles } from "@react-three/drei";
import { motion } from "motion/react";
import { useMemo, useRef } from "react";
import { CatmullRomCurve3, Color, Vector3 } from "three";
import type { Group, Mesh } from "three";

type WorkflowStage = {
  id: string;
  title: string;
  short: string;
  kind: string;
};

const positions: [number, number, number][] = [
  [-2.7, 1.15, 0],
  [0, 1.15, 0.15],
  [2.7, 1.15, 0],
  [2.7, 0, 0.15],
  [0, 0, 0],
  [-2.7, 0, 0.15],
  [-2.7, -1.15, 0],
  [0, -1.15, 0.15],
  [2.7, -1.15, 0],
];

const stageColors = ["#5eead4", "#22d3ee", "#38bdf8", "#818cf8", "#a78bfa", "#c084fc", "#f0abfc", "#fbbf24", "#34d399"];

function FlowPath({ activeIndex }: { activeIndex: number }) {
  const curve = useMemo(
    () => new CatmullRomCurve3(positions.map((position) => new Vector3(...position))),
    [],
  );
  const particle = useRef<Mesh>(null);
  const progress = useRef(0);

  useFrame((_, delta) => {
    progress.current = (progress.current + delta * 0.075) % 1;
    const point = curve.getPointAt(progress.current);
    particle.current?.position.copy(point);
  });

  return (
    <>
      {positions.slice(0, -1).map((position, index) => (
        <Line
          key={index}
          points={[position, positions[index + 1]]}
          color={index < activeIndex ? "#5eead4" : "#334155"}
          lineWidth={index < activeIndex ? 1.7 : 1}
          transparent
          opacity={index < activeIndex ? 0.7 : 0.45}
        />
      ))}
      <mesh ref={particle}>
        <sphereGeometry args={[0.055, 12, 12]} />
        <meshBasicMaterial color="#a7f3d0" toneMapped={false} />
      </mesh>
    </>
  );
}

function StageNode({
  stage,
  index,
  selected,
  onSelect,
}: {
  stage: WorkflowStage;
  index: number;
  selected: boolean;
  onSelect: () => void;
}) {
  const group = useRef<Group>(null);
  const core = useRef<Mesh>(null);
  const color = useMemo(() => new Color(stageColors[index % stageColors.length]), [index]);

  useFrame((state) => {
    const time = state.clock.elapsedTime;
    if (group.current) group.current.position.y = positions[index][1] + Math.sin(time * 0.8 + index) * 0.035;
    if (core.current) {
      const scale = selected ? 1.08 + Math.sin(time * 2.4) * 0.035 : 1;
      core.current.scale.setScalar(scale);
    }
  });

  return (
    <group
      ref={group}
      position={positions[index]}
      onClick={(event) => {
        event.stopPropagation();
        onSelect();
      }}
    >
      <mesh ref={core}>
        <icosahedronGeometry args={[selected ? 0.28 : 0.23, 2]} />
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={selected ? 1.35 : 0.45}
          metalness={0.45}
          roughness={0.24}
        />
      </mesh>
      <mesh rotation={[Math.PI / 2, 0, 0]}>
        <torusGeometry args={[selected ? 0.4 : 0.34, 0.008, 8, 48]} />
        <meshBasicMaterial color={color} transparent opacity={selected ? 0.8 : 0.35} />
      </mesh>
      <pointLight color={color} intensity={selected ? 1.5 : 0.55} distance={2.2} />
      <Html center position={[0, -0.58, 0]} distanceFactor={8} style={{ pointerEvents: "none" }}>
        <button
          type="button"
          onClick={(event) => {
            event.stopPropagation();
            onSelect();
          }}
          className={`min-w-[105px] rounded-lg border px-2.5 py-1.5 text-center backdrop-blur-md transition ${
            selected
              ? "border-emerald-300/35 bg-slate-950/90 text-white shadow-[0_0_24px_rgba(45,212,191,0.12)]"
              : "border-white/[0.08] bg-slate-950/75 text-slate-400 hover:border-white/20 hover:text-white"
          }`}
          style={{ pointerEvents: "auto" }}
        >
          <span className="block font-mono text-[8px] uppercase tracking-[0.18em]" style={{ color: stageColors[index] }}>
            {String(index + 1).padStart(2, "0")} · {stage.kind}
          </span>
          <span className="mt-0.5 block max-w-[130px] truncate text-[10px] font-medium">{stage.title}</span>
        </button>
      </Html>
    </group>
  );
}

function SceneContent({
  stages,
  selectedId,
  onSelect,
}: {
  stages: WorkflowStage[];
  selectedId: string;
  onSelect: (id: string) => void;
}) {
  const selectedIndex = stages.findIndex((stage) => stage.id === selectedId);

  return (
    <>
      <color attach="background" args={["#080d15"]} />
      <fog attach="fog" args={["#080d15", 8, 17]} />
      <ambientLight intensity={0.75} />
      <directionalLight position={[4, 5, 6]} intensity={1.2} color="#dbeafe" />
      <Sparkles count={45} scale={[8.5, 4.5, 2]} size={1.5} speed={0.18} color="#6ee7d8" opacity={0.45} />
      <FlowPath activeIndex={selectedIndex} />
      {stages.slice(0, positions.length).map((stage, index) => (
        <StageNode
          key={stage.id}
          stage={stage}
          index={index}
          selected={stage.id === selectedId}
          onSelect={() => onSelect(stage.id)}
        />
      ))}
      <OrbitControls
        enablePan={false}
        enableZoom={false}
        minPolarAngle={Math.PI / 2.45}
        maxPolarAngle={Math.PI / 1.65}
        minAzimuthAngle={-0.22}
        maxAzimuthAngle={0.22}
      />
    </>
  );
}

export default function WorkflowScene({
  stages,
  selectedId,
  onSelect,
}: {
  stages: WorkflowStage[];
  selectedId: string;
  onSelect: (id: string) => void;
}) {
  const visibleStages = stages.slice(0, positions.length);

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.985 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.55, ease: "easeOut" }}
      className="workflow-scene relative h-[390px] overflow-hidden rounded-2xl border border-white/[0.08] sm:h-[440px]"
    >
      <Canvas
        camera={{ position: [0, 0.1, 9.2], fov: 43 }}
        dpr={[1, 1.6]}
        gl={{ antialias: true, alpha: false }}
        fallback={<div className="grid h-full place-items-center text-sm text-slate-400">3D graphics are unavailable in this browser.</div>}
      >
        <SceneContent stages={visibleStages} selectedId={selectedId} onSelect={onSelect} />
      </Canvas>
      <div className="pointer-events-none absolute left-4 top-4">
        <p className="font-mono text-[9px] uppercase tracking-[0.24em] text-emerald-200/60">Interactive pipeline</p>
        <p className="mt-1 text-[11px] text-slate-500">Select a node · drag to orbit</p>
      </div>
      <div className="pointer-events-none absolute bottom-3 right-4 font-mono text-[9px] uppercase tracking-widest text-slate-600">
        {visibleStages.length} stages · live signal
      </div>
    </motion.div>
  );
}
