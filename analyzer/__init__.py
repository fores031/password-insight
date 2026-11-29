"""Локальный анализатор надёжности пароля."""

from .core import AnalysisResult, Finding, analyze

__all__ = ["analyze", "AnalysisResult", "Finding"]
