def __getattr__(name: str):
    if name == "CloudForgePlatformService":
        from src.services.platform_service import CloudForgePlatformService
        return CloudForgePlatformService
    if name == "PlatformBenchmarkService":
        from src.services.benchmark_service import PlatformBenchmarkService
        return PlatformBenchmarkService
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "CloudForgePlatformService",
    "PlatformBenchmarkService",
]
