const pastTense = { allow: "allowed", flag: "flagged", challenge: "challenged", block: "blocked" };

export default function Explanation({ action, explanation = {} }) {
  const hits = explanation.hits || [];
  const hard = explanation.reason === "hard_rule";
  return <section aria-label="Decision explanation">
    <h2>{pastTense[action] ? "Why was this request " + pastTense[action] + "?" : "Why this decision?"}</h2>
    <p>{hard ? "A rule triggered an immediate block. The machine learning models and fusion step were skipped." :
      explanation.reason === "media_fast_path" ? "The media handling rule allowed this request." :
      explanation.reason === "inspection_unavailable" ? "Inspection was unavailable. The site policy flagged this request." :
      "The combined detector score fell in the " + (action || "recorded") + " decision band."}</p>
    {hits.map(hit => <div key={hit.rule_id}>
      <b>{hit.rule_id}</b> on {hit.surface} (score {hit.score})
      {hit.span && <p>Matched text: <u>{hit.span}</u></p>}
    </div>)}
    <details><summary>Detection details and request ID</summary><pre>{JSON.stringify(explanation, null, 2)}</pre></details>
  </section>;
}
