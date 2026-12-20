import scoverage.ScoverageKeys._

val Scala2 = "2.13.18"
val Scala3 = "3.3.6"
val Tapir = "1.11.50"
val Circe = "0.14.16"
val Http4s = "0.23.30"
val Data = "0.1.0"
val Secrets = "0.1.0"

ThisBuild / organization := "io.github.kots-projects.oauth2"
ThisBuild / publishTo := Some(Registry.publishing("kots-oauth2"))
ThisBuild / credentials ++= Registry.credentials
ThisBuild / resolvers += Registry.resolver("kots-data")
ThisBuild / resolvers += Registry.resolver("kots-secrets")
ThisBuild / version := "0.4.0-SNAPSHOT"
ThisBuild / versionScheme := Some("early-semver")
ThisBuild / licenses := List("LGPL-3.0-or-later" -> url("https://www.gnu.org/licenses/lgpl-3.0.html"))
ThisBuild / scalaVersion := Scala2
ThisBuild / crossScalaVersions := Seq(Scala2, Scala3)

ThisBuild / coverageMinimumStmtTotal := 85
ThisBuild / coverageFailOnMinimum := true
ThisBuild / coverageHighlighting := false

lazy val commonSettings = Seq(
  scalacOptions ++= Seq(
    "-encoding",
    "utf8",
    "-deprecation",
    "-feature",
    "-Xfatal-warnings"
  ) ++ (CrossVersion.partialVersion(scalaVersion.value) match {
    case Some((2, 13)) => Seq("-Xlint", "-Wunused", "-Xsource:3-cross")
    case _             => Seq("-Wunused:all", "-Xlint:all")
  }),
  Compile / console / scalacOptions := Seq.empty,
  Test / parallelExecution := false,
  testFrameworks += new TestFramework("munit.Framework"),
  mimaPreviousArtifacts := previousRelease.value
    .map(previous => organization.value %% name.value % previous)
    .toSet
)

lazy val previousRelease = settingKey[Option[String]]("last published version to check against")

ThisBuild / previousRelease := None

lazy val testSettings = Seq(
  libraryDependencies ++= Seq(
    "org.scalameta" %% "munit" % "1.3.6" % Test,
    "org.scalameta" %% "munit-scalacheck" % "1.3.1" % Test,
    "org.typelevel" %% "cats-laws" % "2.12.0" % Test,
    "org.typelevel" %% "discipline-munit" % "2.0.0" % Test,
    "org.typelevel" %% "munit-cats-effect" % "2.1.0" % Test
  )
)

def module(id: String): Project =
  Project(id, file(s"modules/$id"))
    .settings(commonSettings, testSettings)
    .settings(name := s"kots-oauth2-$id")

lazy val core =
  module("core")
    .settings(libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0")

lazy val jose = module("jose")
  .dependsOn(core)
  .settings(
    libraryDependencies ++= Seq(
      "io.circe" %% "circe-core" % Circe,
      "io.circe" %% "circe-parser" % Circe
    )
  )

lazy val store = module("store")
  .dependsOn(core % "compile->compile;test->test", jose % "compile->compile;test->test")
  .settings(
    libraryDependencies ++= Seq(
      "org.typelevel" %% "cats-effect" % "3.6.0",
      "io.github.kots-projects.data" %% "kots-data-core" % Data,
      "io.github.kots-projects.secrets" %% "kots-secrets-core" % Secrets,
      "io.github.kots-projects.data" %% "kots-data-jdbc" % Data % Test,
      "io.github.kots-projects.data" %% "kots-data-net" % Data % Test,
      "io.github.kots-projects.data" %% "kots-data-pg" % Data % Test,
      "com.h2database" % "h2" % "2.3.232" % Test
    )
  )

lazy val http = module("http")
  .dependsOn(core, jose % "compile->compile;test->test")
  .settings(
    libraryDependencies ++= Seq(
      "com.softwaremill.sttp.tapir" %% "tapir-core" % Tapir,
      "com.softwaremill.sttp.tapir" %% "tapir-json-circe" % Tapir,
      "io.circe" %% "circe-core" % Circe,
      "io.circe" %% "circe-parser" % Circe,
      "com.softwaremill.sttp.tapir" %% "tapir-openapi-docs" % Tapir % Test
    )
  )

lazy val server = module("server").dependsOn(core, store, http, jose % "test->test")

lazy val client = module("client")
  .dependsOn(core % "compile->compile;test->test", jose % "compile->compile;test->test")
  .settings(
    libraryDependencies ++= Seq(
      "org.http4s" %% "http4s-client" % Http4s,
      "io.circe" %% "circe-core" % Circe,
      "io.circe" %% "circe-parser" % Circe,
      "org.typelevel" %% "cats-effect-testkit" % "3.6.0" % Test
    )
  )

lazy val host = module("host")
  .dependsOn(server, client, jose % "test->test", store % "test->test")
  .settings(
    Compile / run / mainClass := Some("kots.oauth2.host.DevServer"),
    assembly / mainClass := Some("kots.oauth2.host.DevServer"),
    assembly / assemblyJarName := "kots-oauth2-host.jar",
    assembly / assemblyMergeStrategy := {
      case PathList("META-INF", "versions", _ @_*) => MergeStrategy.first
      case PathList("META-INF", remainder @ _*) if remainder.lastOption.exists(_ == "module-info.class") =>
        MergeStrategy.discard
      case "module-info.class" => MergeStrategy.discard
      case other               => (assembly / assemblyMergeStrategy).value(other)
    },
    libraryDependencies ++= Seq(
      "com.softwaremill.sttp.tapir" %% "tapir-http4s-server" % Tapir,
      "org.http4s" %% "http4s-ember-server" % Http4s,
      "org.http4s" %% "http4s-ember-client" % Http4s,
      "io.github.kots-projects.data" %% "kots-data-net" % Data,
      "io.github.kots-projects.data" %% "kots-data-pg" % Data,
      "org.typelevel" %% "cats-effect-testkit" % "3.6.0" % Test,
      "io.circe" %% "circe-parser" % Circe % Test
    )
  )

lazy val example = Project("example", file("example"))
  .dependsOn(client, http, core, jose, host)
  .settings(commonSettings, testSettings)
  .settings(
    name := "kots-oauth2-example",
    publish / skip := true,
    mimaPreviousArtifacts := Set.empty,
    coverageMinimumStmtTotal := 0,
    libraryDependencies ++= Seq(
      "io.circe" %% "circe-parser" % Circe,
      "org.http4s" %% "http4s-ember-client" % Http4s
    )
  )

lazy val root = (project in file("."))
  .settings(commonSettings)
  .settings(name := "kots-oauth2", publish / skip := true, mimaPreviousArtifacts := Set.empty)
  .aggregate(core, jose, store, http, server, client, host, example)

addCommandAlias("lint", "scalafmtCheckAll; scalafmtSbtCheck; scalafixAll --check")

addCommandAlias("compatibility", "+mimaReportBinaryIssues")

addCommandAlias("release", "+publishLocal; compatibility")
