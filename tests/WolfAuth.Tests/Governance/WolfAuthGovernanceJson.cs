using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Governance;

/// <summary>Uses the host's actual WolfAuth HTTP serializer configuration in contract tests.</summary>
internal sealed class WolfAuthGovernanceJson
{
    public JsonSerializerOptions Create()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth();
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<global::Microsoft.AspNetCore.Http.Json.JsonOptions>>().Value.SerializerOptions;
    }
}
