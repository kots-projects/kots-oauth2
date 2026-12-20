package kots.oauth2.core

import java.time.Instant

final case class Lifetime private (seconds: Long)

object Lifetime {
  def fromSeconds(seconds: Long): Either[ParseFailure, Lifetime] =
    Either.cond(seconds > 0L, new Lifetime(seconds), ParseFailure("Lifetime", "not positive"))

  def fromMinutes(minutes: Long): Either[ParseFailure, Lifetime] =
    fromSeconds(minutes * 60L)

  def expiresAt(issuedAt: Instant, lifetime: Lifetime): Instant =
    issuedAt.plusSeconds(lifetime.seconds)

  def isExpired(now: Instant, issuedAt: Instant, lifetime: Lifetime): Boolean =
    !now.isBefore(expiresAt(issuedAt, lifetime))
}

sealed trait TokenType

object TokenType {
  case object Access extends TokenType
  case object Refresh extends TokenType
  case object AuthorizationCode extends TokenType
  case object DeviceCode extends TokenType
}

final case class LifetimePolicy(
    accessToken: Lifetime,
    refreshToken: Lifetime,
    authorizationCode: Lifetime,
    deviceCode: Lifetime
)

object LifetimePolicy {
  val defaults: LifetimePolicy = LifetimePolicy(
    accessToken = Lifetime.fromSeconds(3600L).toOption.get,
    refreshToken = Lifetime.fromSeconds(2592000L).toOption.get,
    authorizationCode = Lifetime.fromSeconds(60L).toOption.get,
    deviceCode = Lifetime.fromSeconds(1800L).toOption.get
  )

  def of(policy: LifetimePolicy, tokenType: TokenType): Lifetime = tokenType match {
    case TokenType.Access            => policy.accessToken
    case TokenType.Refresh           => policy.refreshToken
    case TokenType.AuthorizationCode => policy.authorizationCode
    case TokenType.DeviceCode        => policy.deviceCode
  }
}

/** Lifetimes by client; a client without its own policy gets the fallback. */
final case class Lifetimes(fallback: LifetimePolicy, clients: Map[ClientId, LifetimePolicy] = Map.empty) {

  /** The lifetime of a token of the type issued to the client. */
  def of(client: ClientId, tokenType: TokenType): Lifetime =
    LifetimePolicy.of(clients.getOrElse(client, fallback), tokenType)
}

/** The clock difference a verifier tolerates, from zero up to the bound. */
final case class ClockSkew private (duration: java.time.Duration)

object ClockSkew {

  /** The largest skew a verifier may tolerate. */
  val Bound: java.time.Duration = java.time.Duration.ofMinutes(5L)

  /** No tolerance. */
  val zero: ClockSkew = new ClockSkew(java.time.Duration.ZERO)

  /** The tolerance used where none is configured. */
  val default: ClockSkew = new ClockSkew(java.time.Duration.ofSeconds(60L))

  def from(duration: java.time.Duration): Either[ParseFailure, ClockSkew] =
    if (duration.isNegative) Left(ParseFailure("ClockSkew", "negative"))
    else if (duration.compareTo(Bound) > 0) Left(ParseFailure("ClockSkew", "above the bound"))
    else Right(new ClockSkew(duration))
}
