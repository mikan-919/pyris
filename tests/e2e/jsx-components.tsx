const Pill = ({ text }: { text: string }) => <span class="pill">{text}</span>;

export const UserCard = ({ name, role = "member" }: { name: string; role?: string }) => (
  <div class="user-card">
    <h3>{name}</h3>
    <Pill text={role} />
  </div>
);

const PageShell = ({ title, children }: { title: string; children?: any }) => (
  <main data-title={title}>
    <div class="content">{children}</div>
  </main>
);

export default PageShell;
