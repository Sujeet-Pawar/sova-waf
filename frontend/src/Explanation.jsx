export default function Explanation({ explanation = {} }) {
  const hits = explanation.hits || [];
  return <section aria-label="Decision explanation">
    <strong>Why this decision?</strong>
    <p>{explanation.reason === 'hard_rule' ? 'A high-confidence rule triggered an immediate block.' :
      'The engine combined detector scores and compared the result with its decision thresholds.'}</p>
    {hits.map(hit => <p key={hit.rule_id}><b>{hit.rule_id === 'sqli.or_tautology' ?
      'SQL injection pattern in an OR comparison' : hit.rule_id}</b> ? {hit.surface} ? rule score {hit.score}</p>)}
    <details><summary>Detection details and request ID</summary><pre>{JSON.stringify(explanation, null, 2)}</pre></details>
  </section>;
}
