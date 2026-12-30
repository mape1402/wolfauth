namespace WolfAuth;

/// <summary>Declares a host policy evaluator that does not mutate external state during an isolated simulation.</summary>
public interface IWolfAuthReadOnlyPolicyEvaluator : IWolfAuthPolicyEvaluator
{
}
