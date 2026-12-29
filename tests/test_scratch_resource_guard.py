from pathlib import Path

import pytest

from yaradec.training.resources import exclusive_mlx_job


def test_another_model_job_is_rejected_until_owner_releases_lock(tmp_path: Path) -> None:
    with exclusive_mlx_job(tmp_path):
        with pytest.raises(RuntimeError, match="another scratch MLX job"):
            with exclusive_mlx_job(tmp_path):
                pytest.fail("two simultaneous model jobs acquired the lock")
    with exclusive_mlx_job(tmp_path):
        pass


def test_failed_job_releases_lock(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="job failed"):
        with exclusive_mlx_job(tmp_path):
            raise ValueError("job failed")
    with exclusive_mlx_job(tmp_path):
        pass
