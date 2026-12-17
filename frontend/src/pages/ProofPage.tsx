import { useEffect, useState } from "react";
import { getProofDetail, getProofs, type ProofDetailView, type ProofListItem } from "../api/web";

export function ProofPage({ selectedTarget }: { selectedTarget: string | null }) {
  const [proofs, setProofs] = useState<ProofListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedProof, setSelectedProof] = useState<ProofDetailView | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<"timeline" | "evidence" | "outputs">("timeline");

  useEffect(() => {
    setLoading(true);
    getProofs(selectedTarget || undefined)
      .then((res) => setProofs(res))
      .catch(() => setProofs([]))
      .finally(() => setLoading(false));
  }, [selectedTarget]);

  const handleOpenProof = (target: string, proofId: string) => {
    setDetailLoading(true);
    getProofDetail(target, proofId)
      .then((res) => setSelectedProof(res))
      .catch(() => setSelectedProof(null))
      .finally(() => setDetailLoading(false));
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* Header */}
      <div style={{
        padding: "24px",
        borderRadius: "20px",
        background: "rgba(255, 255, 255, 0.8)",
        border: "1px solid rgba(15, 23, 42, 0.08)",
        backdropFilter: "blur(16px)",
      }}>
        <h2 style={{ margin: 0, fontSize: "24px", fontWeight: 800 }}>📋 Proof & Evidence Explorer</h2>
        <p style={{ margin: "4px 0 0", color: "#64748b", fontSize: "14px" }}>
          Inspect automated proof packages, evidence timelines, condensed key points, and raw tool output files collected during security tests.
        </p>
      </div>

      {loading ? (
        <div style={{ padding: "40px", textAlign: "center", color: "#64748b" }}>Loading proof packages...</div>
      ) : proofs.length === 0 ? (
        <div style={{ padding: "40px", textAlign: "center", background: "white", borderRadius: "20px", border: "1px solid rgba(15,23,42,0.08)" }}>
          <p style={{ margin: 0, fontSize: "16px", color: "#64748b" }}>No proof packages collected yet.</p>
          <span style={{ fontSize: "13px", color: "#94a3b8" }}>Proofs are automatically assembled when findings are confirmed during a pentest task.</span>
        </div>
      ) : (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: "16px" }}>
          {proofs.map((p) => (
            <div
              key={p.proof_id}
              onClick={() => handleOpenProof(p.target, p.proof_id)}
              style={{
                padding: "20px",
                borderRadius: "20px",
                background: "white",
                border: "1px solid rgba(15, 23, 42, 0.08)",
                cursor: "pointer",
                boxShadow: "0 4px 16px rgba(0,0,0,0.04)",
                display: "flex",
                flexDirection: "column",
                gap: "10px",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: "12px", fontWeight: 800, textTransform: "uppercase", padding: "4px 10px", borderRadius: "12px", background: p.severity === "critical" || p.severity === "high" ? "rgba(220,38,38,0.1)" : "rgba(37,99,235,0.1)", color: p.severity === "critical" || p.severity === "high" ? "#dc2626" : "#2563eb" }}>
                  {p.severity}
                </span>
                <span style={{ fontSize: "12px", color: "#94a3b8" }}>{p.assembled_at ? p.assembled_at.split("T")[0] : ""}</span>
              </div>
              <div style={{ fontWeight: 800, color: "#0f172a", fontSize: "16px" }}>
                {p.vuln_type || "Security Finding"}
              </div>
              <p style={{ margin: 0, color: "#475569", fontSize: "13px", lineHeight: "1.5" }}>
                {p.finding_summary}
              </p>
              <div style={{ display: "flex", gap: "12px", fontSize: "12px", color: "#64748b", marginTop: "auto", paddingTop: "8px", borderTop: "1px solid #f1f5f9" }}>
                <span>🎯 {p.target}</span>
                <span>📦 {p.evidence_count} evidence items</span>
                {p.total_raw_bytes_saved > 0 && <span>⚡ Saved {(p.total_raw_bytes_saved / 1024).toFixed(1)} KB</span>}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Proof Detail Inspector Modal */}
      {selectedProof && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(15, 23, 42, 0.6)",
            backdropFilter: "blur(6px)",
            display: "grid",
            placeItems: "center",
            zIndex: 100,
            padding: "24px",
          }}
          onClick={() => setSelectedProof(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "100%",
              maxWidth: "900px",
              maxHeight: "85vh",
              background: "white",
              borderRadius: "24px",
              padding: "28px",
              display: "flex",
              flexDirection: "column",
              boxShadow: "0 24px 60px rgba(0,0,0,0.3)",
              overflow: "hidden",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px" }}>
              <div>
                <h3 style={{ margin: 0, fontSize: "20px", fontWeight: 800 }}>{selectedProof.evidence?.vuln_type || "Proof Package"}</h3>
                <span style={{ color: "#64748b", fontSize: "13px" }}>Target: {selectedProof.target} · ID: {selectedProof.proof_id}</span>
              </div>
              <button
                onClick={() => setSelectedProof(null)}
                style={{ width: "36px", height: "36px", borderRadius: "50%", border: "none", background: "#f1f5f9", fontSize: "18px", cursor: "pointer" }}
              >
                ✕
              </button>
            </div>

            {/* Tab navigation */}
            <div style={{ display: "flex", gap: "8px", borderBottom: "1px solid #e2e8f0", paddingBottom: "12px", marginBottom: "16px" }}>
              <button
                onClick={() => setActiveTab("timeline")}
                style={{ padding: "8px 16px", borderRadius: "12px", border: "none", background: activeTab === "timeline" ? "#2563eb" : "#f1f5f9", color: activeTab === "timeline" ? "white" : "#475569", fontWeight: 700, cursor: "pointer" }}
              >
                Timeline Markdown
              </button>
              <button
                onClick={() => setActiveTab("evidence")}
                style={{ padding: "8px 16px", borderRadius: "12px", border: "none", background: activeTab === "evidence" ? "#2563eb" : "#f1f5f9", color: activeTab === "evidence" ? "white" : "#475569", fontWeight: 700, cursor: "pointer" }}
              >
                Structured JSON
              </button>
              <button
                onClick={() => setActiveTab("outputs")}
                style={{ padding: "8px 16px", borderRadius: "12px", border: "none", background: activeTab === "outputs" ? "#2563eb" : "#f1f5f9", color: activeTab === "outputs" ? "white" : "#475569", fontWeight: 700, cursor: "pointer" }}
              >
                Tool Outputs ({selectedProof.tool_outputs?.length ?? 0})
              </button>
            </div>

            <div style={{ flex: 1, overflowY: "auto", background: "#f8fafc", padding: "20px", borderRadius: "16px", fontFamily: "monospace", fontSize: "13px", lineHeight: "1.6" }}>
              {detailLoading ? (
                "Loading proof details..."
              ) : activeTab === "timeline" ? (
                <div style={{ whiteSpace: "pre-wrap" }}>{selectedProof.timeline}</div>
              ) : activeTab === "evidence" ? (
                <pre style={{ margin: 0 }}>{JSON.stringify(selectedProof.evidence, null, 2)}</pre>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
                  {selectedProof.tool_outputs?.map((out) => (
                    <div key={out.name} style={{ background: "white", padding: "14px", borderRadius: "12px", border: "1px solid #cbd5e1" }}>
                      <div style={{ fontWeight: 800, color: "#1e293b", marginBottom: "8px" }}>📄 {out.name}</div>
                      <pre style={{ margin: 0, overflowX: "auto", color: "#334155" }}>{out.content}</pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
