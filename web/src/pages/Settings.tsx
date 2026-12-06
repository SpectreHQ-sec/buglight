import { useParams } from "react-router-dom";
import AccessCard from "../components/AccessCard";
import RunDialCard from "../components/RunDialCard";
import ScopeCard from "../components/ScopeCard";

/** Every setting that is the project's own, and nothing global: the three
 *  files under config/ edited as forms - run.toml (the engine dial),
 *  scope.toml (the consent) and config.toml (the [access] lists and the
 *  egress headers). The accounts and models they pick from live in
 *  ~/.config/buglight/config.toml and are shown as names only. */
export default function Settings() {
  const { project } = useParams();

  return (
    <>
      <header className="page-head">
        <h1>Settings</h1>
        <span className="dim">the project files - run.toml · scope.toml · config.toml</span>
      </header>
      {project && <RunDialCard project={project} />}
      {project && <ScopeCard project={project} />}
      {project && <AccessCard project={project} />}
    </>
  );
}
