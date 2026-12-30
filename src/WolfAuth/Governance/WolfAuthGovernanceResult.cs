namespace WolfAuth;

/// <summary>Returns a bounded governance result with an explicit decision reason and authoritative policy version.</summary>
/// <typeparam name="T">The operation's typed response.</typeparam>
public sealed record WolfAuthGovernanceResult<T>
{
    /// <summary>Gets whether the operation completed successfully.</summary>
    public required bool Succeeded { get; init; }
    /// <summary>Gets the fixed decision or failure reason, without raw provider exception text.</summary>
    public required string Reason { get; init; }
    /// <summary>Gets the host policy version used for authorization, when available.</summary>
    public string? PolicyVersion { get; init; }
    /// <summary>Gets the successful response; failures do not expose protected data.</summary>
    public T? Value { get; init; }
}
