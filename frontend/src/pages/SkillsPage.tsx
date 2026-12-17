import { useEffect, useState } from "react";
import { getSkillPreview, getSkills, searchSkills, type SkillsCategoriesView, type SkillSearchResult } from "../api/web";

export function SkillsPage() {
  const [data, setData] = useState<SkillsCategoriesView | null>(null);
  const [query, setQuery] = useState("");
  const [searchResults, setSearchResults] = useState<SkillSearchResult[] | null>(null);
  const [activeCategory, setActiveCategory] = useState<string>("all");
  const [loading, setLoading] = useState(true);
  const [selectedSkill, setSelectedSkill] = useState<string | null>(null);
  const [previewContent, setPreviewContent] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    getSkills()
      .then((res) => setData(res))
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, []);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) {
      setSearchResults(null);
      return;
    }
    setLoading(true);
    searchSkills(query)
      .then((res) => setSearchResults(res))
      .catch(() => setSearchResults([]))
      .finally(() => setLoading(false));
  };

  const handleOpenSkill = (skillName: string) => {
    setSelectedSkill(skillName);
    setPreviewLoading(true);
    getSkillPreview(skillName)
      .then((res) => setPreviewContent(res.content))
      .catch((err) => setPreviewContent(String(err)))
      .finally(() => setPreviewLoading(false));
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      {/* Header card */}
      <div style={{
        padding: "24px",
        borderRadius: "20px",
        background: "rgba(255, 255, 255, 0.8)",
        border: "1px solid rgba(15, 23, 42, 0.08)",
        backdropFilter: "blur(16px)",
      }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "16px" }}>
          <div>
            <h2 style={{ margin: 0, fontSize: "24px", fontWeight: 800 }}>📚 Cybersecurity Skills Library</h2>
            <p style={{ margin: "4px 0 0", color: "#64748b", fontSize: "14px" }}>
              Explore over {data?.total_skills ?? 817} specialized cybersecurity skills, workflow guides, and reference documents available to the AI agent.
            </p>
          </div>
          <form onSubmit={handleSearch} style={{ display: "flex", gap: "8px", minWidth: "300px" }}>
            <input
              type="text"
              placeholder="Search skills (e.g. sql injection, jwt, docker)..."
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                if (!e.target.value.trim()) setSearchResults(null);
              }}
              style={{
                flex: 1,
                padding: "10px 14px",
                borderRadius: "12px",
                border: "1px solid rgba(15, 23, 42, 0.15)",
                fontSize: "14px",
              }}
            />
            <button
              type="submit"
              style={{
                padding: "10px 16px",
                borderRadius: "12px",
                background: "linear-gradient(135deg, #2563eb, #0891b2)",
                color: "white",
                border: "none",
                fontWeight: 700,
                cursor: "pointer",
              }}
            >
              Search
            </button>
          </form>
        </div>

        {/* Category Pills */}
        {!searchResults && data && (
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginTop: "20px" }}>
            <button
              onClick={() => setActiveCategory("all")}
              style={{
                padding: "6px 14px",
                borderRadius: "20px",
                fontSize: "13px",
                fontWeight: 700,
                border: "1px solid",
                borderColor: activeCategory === "all" ? "#2563eb" : "rgba(15,23,42,0.1)",
                background: activeCategory === "all" ? "rgba(37,99,235,0.1)" : "white",
                color: activeCategory === "all" ? "#2563eb" : "#475569",
                cursor: "pointer",
              }}
            >
              All Categories ({data.total_skills})
            </button>
            {Object.entries(data.categories).map(([cat, skills]) => (
              <button
                key={cat}
                onClick={() => setActiveCategory(cat)}
                style={{
                  padding: "6px 14px",
                  borderRadius: "20px",
                  fontSize: "13px",
                  fontWeight: 700,
                  border: "1px solid",
                  borderColor: activeCategory === cat ? "#2563eb" : "rgba(15,23,42,0.1)",
                  background: activeCategory === cat ? "rgba(37,99,235,0.1)" : "white",
                  color: activeCategory === cat ? "#2563eb" : "#475569",
                  cursor: "pointer",
                }}
              >
                {cat} ({skills.length})
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Main Grid */}
      {loading ? (
        <div style={{ padding: "40px", textAlign: "center", color: "#64748b" }}>Loading skills library...</div>
      ) : searchResults ? (
        <div>
          <h3 style={{ margin: "0 0 16px", fontSize: "18px" }}>Search Results ({searchResults.length})</h3>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))", gap: "16px" }}>
            {searchResults.map((item) => (
              <div
                key={item.name}
                onClick={() => handleOpenSkill(item.name)}
                style={{
                  padding: "16px",
                  borderRadius: "16px",
                  background: "white",
                  border: "1px solid rgba(15, 23, 42, 0.1)",
                  cursor: "pointer",
                  transition: "transform 0.15s, box-shadow 0.15s",
                  boxShadow: "0 4px 12px rgba(0,0,0,0.03)",
                }}
              >
                <div style={{ fontWeight: 800, color: "#1e293b", fontSize: "15px" }}>{item.title}</div>
                <div style={{ color: "#2563eb", fontSize: "12px", fontFamily: "monospace", margin: "4px 0" }}>{item.name}</div>
                <p style={{ margin: 0, color: "#64748b", fontSize: "13px", display: "-webkit-box", WebkitLineClamp: 3, WebkitBoxOrient: "vertical", overflow: "hidden" }}>
                  {item.description}
                </p>
              </div>
            ))}
          </div>
        </div>
      ) : data ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
          {Object.entries(data.categories)
            .filter(([cat]) => activeCategory === "all" || activeCategory === cat)
            .map(([cat, skills]) => (
              <div key={cat}>
                <h3 style={{ margin: "0 0 14px", fontSize: "18px", color: "#1e293b", display: "flex", alignItems: "center", gap: "8px" }}>
                  <span>{cat}</span>
                  <span style={{ fontSize: "12px", background: "rgba(37,99,235,0.1)", color: "#2563eb", padding: "2px 8px", borderRadius: "10px" }}>{skills.length}</span>
                </h3>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))", gap: "16px" }}>
                  {skills.map((item) => (
                    <div
                      key={item.name}
                      onClick={() => handleOpenSkill(item.name)}
                      style={{
                        padding: "16px",
                        borderRadius: "16px",
                        background: "white",
                        border: "1px solid rgba(15, 23, 42, 0.08)",
                        cursor: "pointer",
                        boxShadow: "0 4px 12px rgba(0,0,0,0.03)",
                      }}
                    >
                      <div style={{ fontWeight: 800, color: "#0f172a", fontSize: "15px" }}>{item.title}</div>
                      <div style={{ color: "#2563eb", fontSize: "12px", fontFamily: "monospace", margin: "4px 0" }}>{item.name}</div>
                      {item.description && (
                        <p style={{ margin: 0, color: "#64748b", fontSize: "13px", display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden" }}>
                          {item.description}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            ))}
        </div>
      ) : null}

      {/* Skill Markdown Modal Previewer */}
      {selectedSkill && (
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
          onClick={() => setSelectedSkill(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              width: "100%",
              maxWidth: "850px",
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
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", borderBottom: "1px solid #e2e8f0", paddingBottom: "16px" }}>
              <div>
                <h3 style={{ margin: 0, fontSize: "20px", fontWeight: 800 }}>{selectedSkill}</h3>
                <span style={{ color: "#64748b", fontSize: "13px" }}>Skill Documentation Preview</span>
              </div>
              <button
                onClick={() => setSelectedSkill(null)}
                style={{
                  width: "36px",
                  height: "36px",
                  borderRadius: "50%",
                  border: "none",
                  background: "#f1f5f9",
                  fontSize: "18px",
                  cursor: "pointer",
                }}
              >
                ✕
              </button>
            </div>
            <div style={{ flex: 1, overflowY: "auto", background: "#f8fafc", padding: "20px", borderRadius: "16px", fontFamily: "monospace", fontSize: "13px", lineHeight: "1.6", whiteSpace: "pre-wrap" }}>
              {previewLoading ? "Loading skill documentation..." : previewContent}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
