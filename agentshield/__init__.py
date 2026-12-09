"""AgentShield: a firewall for AI agents."""
__version__ = "0.3.0"
__all__ = ["Guard", "ToolBlocked", "Verdict"]


def __getattr__(name):  # lazy, so `python -m agentshield.hook` stays fast
    if name in __all__:
        from . import guard

        return getattr(guard, name)
    raise AttributeError(name)
