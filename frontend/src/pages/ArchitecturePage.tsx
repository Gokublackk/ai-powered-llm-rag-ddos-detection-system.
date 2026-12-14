import { Workflow } from "lucide-react";
import architectureWorkflow from "../../../docs/project_architecture_workflow.html?raw";

export default function ArchitecturePage() {
  return (
    <section className="space-y-4">
      <header className="page-heading">
        <div>
          <p className="eyebrow"><Workflow size={14} /> SYSTEM ARCHITECTURE</p>
          <h1>Detection workflow</h1>
          <p>The existing interactive project workflow, embedded without replacing its controls or animations.</p>
        </div>
      </header>
      <iframe
        title="Project architecture workflow"
        srcDoc={architectureWorkflow}
        sandbox="allow-scripts"
        className="architecture-embed"
      />
    </section>
  );
}
