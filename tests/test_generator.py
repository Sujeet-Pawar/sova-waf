from pathlib import Path

from traffic_generator.generator import YOUTUBE_WATCH, generate


def test_generate_includes_youtube_and_jwt(tmp_path: Path):
    n_b, n_a = generate(80, 40, output_dir=tmp_path, seed=1)
    assert n_b >= 80 and n_a >= 40
    text = (tmp_path / "benign.jsonl").read_text(encoding="utf-8")
    assert YOUTUBE_WATCH in text
    assert "Bearer " in text
    assert "eyJ" in text
    hard = (tmp_path / "hard_negatives.jsonl").read_text(encoding="utf-8")
    assert "watch?v=6C-xmYnZ_Rc" in hard or YOUTUBE_WATCH in hard
