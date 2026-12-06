import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";

/** "/" sends you to the first project, or offers to create one. */
export default function ProjectPicker() {
  const navigate = useNavigate();

  useEffect(() => {
    api
      .projects()
      .then((projects) => {
        if (projects.length > 0) navigate(`/p/${projects[0].name}/overview`, { replace: true });
      })
      .catch(console.error);
  }, [navigate]);

  return (
    <div className="empty">
      <h1>Buglight</h1>
      <p>
        no projects yet - create one with <code>buglight init &lt;name&gt;</code>
      </p>
    </div>
  );
}
