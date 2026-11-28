import { FaGithub, FaLinkedin, FaExternalLinkAlt } from 'react-icons/fa'
import './App.css'

const builds = [
  {
    num: '01',
    tag: 'FLAGSHIP BUILD',
    name: 'Compliance Automation Lab',
     metric: '40% AT RISK to 83% GOOD across 10 projects',
    desc: 'A live GRC engineering build on AWS following the AJ Yawn curriculum. Python control mapping across NIST 800-53, ISO 27001, and SOC 2. Flask risk scoring app. boto3 AWS Config compliance checker. Terraform baseline deployed to a live account. Security Hub CSPM with FSBP and CIS v1.2.0. GitHub Actions CI/CD gate blocking non-compliant configs before merge. Cosign keyless signing with tamper verification on infrastructure artifacts.',
    tags: ['Python', 'Terraform', 'AWS Security Hub', 'boto3', 'GitHub Actions', 'NIST 800-53', 'OSCAL'],
        links: [
      { label: 'GitHub', href: 'https://github.com/doneal78/grc-compliance-checker', icon: 'github', primary: true }
    ]
  },
  {
    num: '02',
    tag: 'EVIDENCE PIPELINE',
    name: 'SOC 2 Evidence Pipeline',
    metric: '457 Security Hub findings mapped to SOC 2 Trust Services Criteria',
    desc: 'Python pipeline that pulls live Security Hub findings and AWS Config compliance data using boto3, processes them through pandas, and generates a formatted Excel workbook with sheets mapped to SOC 2 Trust Services Criteria categories. Replaces manual screenshot-based evidence collection with a repeatable, code-driven process.',
    tags: ['Python', 'boto3', 'AWS Security Hub', 'AWS Config', 'pandas', 'SOC 2'],
    links: [
      { label: 'GitHub', href: 'https://github.com/doneal78/grc-soc2-pipeline', icon: 'github', primary: true }
    ]
  },
  {
    num: '03',
    tag: 'WEEKLY CHALLENGES',
    name: 'GRC Engineering Club Builds',
    metric: 'CGE-AUD certified · July 2026 · 6 of 6 weeks complete',
    desc: 'Six weekly challenge builds submitted to the GRC Engineering Club prize pool. GitHub Actions CI/CD gate blocks non-compliant Terraform configs before merge. Cosign keyless signing with cryptographic chain of custody on all evidence artifacts. NIST 800-53 Rev 5 baseline deployed into a live Security Hub account. Two OSCAL documents validated with trestle returning VALID. Deliberate CM-6 tagging violation blocked at platform level with preserved evidence artifact.',
    tags: ['GitHub Actions', 'Cosign', 'NIST 800-53 Rev 5', 'Policy-as-Code', 'CI/CD'],
    links: [
      { label: 'Club profile', href: 'https://directory.grcengclub.com/engineers/doneal78/', icon: 'ext', primary: false },
      { label: 'Pipeline repo', href: 'https://github.com/doneal78/grc-engineering-pipeline', icon: 'github', primary: true }
    ]
  },
  {
    num: '04',
    tag: 'OSCAL SSP',
    name: 'OSCAL System Security Plan',
    metric: '21 NIST 800-53 controls, trestle validate VALID',
    desc: 'Machine-readable System Security Plan documenting 21 NIST 800-53 controls in OSCAL 1.2.1 format. Component definitions map each control to its implementation evidence and signed artifacts. Validated with compliance-trestle returning VALID on both the component definition and profile documents. Built for FedRAMP and federal compliance contexts where OSCAL is increasingly required.',
    tags: ['OSCAL 1.2.1', 'compliance-trestle', 'NIST 800-53', 'Python', 'FedRAMP'],
    links: [
      { label: 'GitHub', href: 'https://github.com/doneal78/grc-oscal-ssp', icon: 'github', primary: true }
    ]
  }
]

const methods = [
  {
    num: '01',
    title: 'Build the control in code',
    desc: 'Policy-as-code, Infrastructure-as-Code, and compliance automation replace manual checklists with reproducible, version-controlled evidence.'
  },
  {
    num: '02',
    title: 'Prove it in production',
    desc: 'Real AWS accounts, live Security Hub findings, and CI/CD gates that enforce compliance before anything merges. Not a lab screenshot.'
  },
  {
    num: '03',
    title: 'Ship the evidence',
    desc: 'Signed artifacts, audit-ready documentation, and automated evidence collection that survives the next assessor who has never met you.'
  }
]

function LinkIcon({ type }) {
  if (type === 'github') return <FaGithub size={13} />
  return <FaExternalLinkAlt size={11} />
}

function App() {
  return (
    <div className="app">
      <nav className="nav">
        <a href="#top" className="nav-brand">
          ControlRecon <span>GRC Labs</span>
        </a>
        <div className="nav-links">
          <a href="#builds">Builds</a>
          <a href="#method">Method</a>
          <a href="#about">About</a>
          <a href="https://davidoneal.dev" className="nav-ext" target="_blank" rel="noopener noreferrer">davidoneal.dev</a>
        </div>
      </nav>

      <section className="hero" id="top">
        <div className="hero-label">ControlRecon GRC Labs</div>
        <h1>
          GRC engineering built in code.<br />
          Compliance posture <em>proven in production.</em>
        </h1>
        <p className="hero-sub">
          A public build log of GRC engineering work on AWS. Real accounts, live findings,
          signed artifacts, and automated evidence. Not described, deployed.
        </p>
        <div className="hero-actions">
          <a href="#builds" className="btn-primary">View the builds</a>
          <a href="https://davidoneal.dev" className="btn-secondary" target="_blank" rel="noopener noreferrer">Full portfolio</a>
        </div>

        <div className="terminal">
          <div className="terminal-bar">
            <div className="terminal-dot" style={{background:'#FF5F57'}} />
            <div className="terminal-dot" style={{background:'#FFBD2E'}} />
            <div className="terminal-dot" style={{background:'#28C840'}} />
            <span className="terminal-title">compliance-automation-lab -- aws-security-hub</span>
          </div>
          <div className="terminal-body">
            <div><span className="t-cmd">$</span> <span className="t-comment"># Security Hub CSPM baseline -- live account</span></div>
            <div><span className="t-cmd">$</span> terraform apply -auto-approve</div>
            <div style={{marginTop:'0.5rem'}}><span className="t-key">aws_securityhub_standards_subscription</span> <span className="t-val">FSBP</span> <span className="t-good">created</span></div>
            <div><span className="t-key">aws_securityhub_standards_subscription</span> <span className="t-val">CIS v1.2.0</span> <span className="t-good">created</span></div>
            <div><span className="t-key">aws_securityhub_standards_subscription</span> <span className="t-val">NIST 800-53 Rev 5</span> <span className="t-good">created</span></div>
            <div style={{marginTop:'0.5rem'}}><span className="t-comment"># Compliance posture delta</span></div>
            <div><span className="t-key">BEFORE</span> <span className="t-warn">40% AT RISK</span></div>
            <div><span className="t-key">AFTER</span> <span className="t-good">78% NEEDS IMPROVEMENT</span></div>
            <div style={{marginTop:'0.5rem'}}><span className="t-cmd">$</span> <span className="t-cursor" /></div>
          </div>
        </div>
      </section>

      <div className="stats-bar">
        <div className="stat">
          <span className="stat-num">10</span>
          <span className="stat-label">Projects completed</span>
        </div>
        <div className="stat">
          <span className="stat-num">3</span>
          <span className="stat-label">AWS frameworks active</span>
        </div>
        <div className="stat">
          <span className="stat-num">6</span>
          <span className="stat-label">GRC Club challenges</span>
        </div>
        <div className="stat">
          <span className="stat-num">CGE-AUD</span>
          <span className="stat-label">Certified 2026</span>
        </div>
      </div>

      <section className="section" id="builds">
        <div className="section-label">// builds section</div>
        <h2>Work that ships evidence,<br />not slide decks.</h2>
        <p className="section-sub">
          Each build starts with a real compliance problem and ends with
          deployable code, auditable artifacts, and measurable posture improvement.
        </p>

        <div className="cert-list">
          <div className="cert-banner">
            <div className="cert-banner-text">
              <h3>Certified GRC Engineer, Auditor Specialty (CGE-AUD)</h3>
              <p>GRC Engineering Club - Issued July 21, 2026 - Valid July 21, 2027</p>
            </div>
            <a href="https://cert.grcengclub.com/verify/cgeaud-3f4e4e28-c2e9-4162-9b6b-48e06b47caaf" target="_blank" rel="noopener noreferrer" className="cert-verify-btn">Verify credential</a>
          </div>
          <div className="cert-banner">
            <div className="cert-banner-text">
              <h3>ISO/IEC 27001:2022 Lead Auditor</h3>
              <p>Certificate of Competency earned through training and a skills-based exam. Mastermind Assurance - Issued November 2026 - Expires November 8, 2029</p>
            </div>
            <a href="https://www.credly.com/badges/65b58dff-8353-4eaa-b75f-98f19e344e36" target="_blank" rel="noopener noreferrer" className="cert-verify-btn">Verify credential</a>
          </div>
          <div className="cert-banner">
            <div className="cert-banner-text">
              <h3>ISO/IEC 42001:2023 Lead Auditor</h3>
              <p>Certificate of Competency earned through training and a skills-based exam. Mastermind Assurance - Issued November 2026</p>
            </div>
          </div>
        </div>

        <div className="builds-grid">
          {builds.map(b => (
            <div className="build-card" key={b.num}>
              <div className="build-num">{b.num}</div>
              <div className="build-tag">{b.tag}</div>
              <h3>{b.name}</h3>
              <div className="build-metric">{b.metric}</div>
              <p>{b.desc}</p>
              <div className="build-tags">
                {b.tags.map(t => (
                  <span className="tag" key={t}>{t}</span>
                ))}
              </div>
              {b.links.length > 0 && (
                <div className="build-links">
                  {b.links.map(l => (
                    <a key={l.label} href={l.href} target="_blank" rel="noopener noreferrer" className={l.primary ? 'build-link build-link-primary' : 'build-link'}>
                      <LinkIcon type={l.icon} />
                      {l.label}
                    </a>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      </section>

      <section className="section" id="method">
        <div className="section-label">// method</div>
        <h2>Governance should leave<br />evidence behind.</h2>
        <p className="section-sub">
          Framework fluency matters. The harder work is building controls
          that keep producing evidence after the engagement ends.
        </p>
        <div className="method-grid">
          {methods.map(m => (
            <div className="method-card" key={m.num}>
              <div className="method-num">{m.num}</div>
              <h3>{m.title}</h3>
              <p>{m.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="section" id="about">
        <div className="section-label">// about</div>
        <h2>Built from the compliance<br />layer up.</h2>
        <div className="about-grid">
          <div className="about-text">
            <p>
              I am David O'Neal, a GRC engineer and AI security practitioner with 8+ years
              across IT operations, security operations, and compliance in financial services,
              government, aerospace, and industrial environments.
            </p>
            <p>
              This lab is where I build in public. Everything here started as a real
              compliance problem and ended as deployable code with auditable evidence.
              No slide decks. No screenshots of someone else's dashboard.
            </p>
            <p>
              I founded ControlRecon to deliver GRC and AI security advisory services to
              SMBs that need practical security guidance without a full-time security team.
            </p>
            <div style={{marginTop:'1.5rem', display:'flex', gap:'1rem', flexWrap:'wrap'}}>
              <a href="https://davidoneal.dev" className="btn-secondary" target="_blank" rel="noopener noreferrer">Full portfolio</a>
              <a href="https://linkedin.com/in/david-oneal" className="btn-secondary" target="_blank" rel="noopener noreferrer">LinkedIn</a>
            </div>
          </div>
          <div className="about-stack">
            <h4>Frameworks</h4>
            <ul className="stack-list">
              {['NIST 800-53', 'NIST AI RMF', 'ISO 27001', 'SOC 2'].map(s => (
                <li key={s}>{s}</li>
              ))}
            </ul>
            <h4>Cloud and Automation</h4>
            <ul className="stack-list">
              {['AWS Security Hub', 'Terraform', 'boto3', 'GitHub Actions', 'Python', 'Flask', 'Cosign'].map(s => (
                <li key={s}>{s}</li>
              ))}
            </ul>
            <h4>AI and Security</h4>
            <ul className="stack-list">
              {['Gemini 2.5 Flash', 'Prompt Engineering', 'Ollama', 'AI Risk Assessment', 'Splunk', 'Tenable.io'].map(s => (
                <li key={s}>{s}</li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      <div className="connect-section" id="connect">
        <h2>Let us make the compliance<br />inspectable.</h2>
        <p>Interested in GRC engineering, cloud compliance automation, or AI security governance?</p>
        <div className="connect-links">
          <a href="https://linkedin.com/in/david-oneal" className="btn-primary" target="_blank" rel="noopener noreferrer">
            <FaLinkedin size={16} /> Connect on LinkedIn
          </a>
           <a href="https://github.com/doneal78" className="btn-secondary" target="_blank" rel="noopener noreferrer">
            <FaGithub size={16} /> View the code
          </a>
          <a href="https://github.com/doneal78" className="btn-secondary" target="_blank" rel="noopener noreferrer">
            <FaGithub size={16} /> GitHub
          </a>
        </div>
      </div>

      <footer className="footer">
        <div className="footer-brand"><span>ControlRecon</span> GRC Labs - David O'Neal</div>
        <a href="https://davidoneal.dev" className="footer-link">davidoneal.dev</a>
      </footer>
    </div>
  )
}

export default App
