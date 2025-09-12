import { useState, useEffect } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Progress } from "@/components/ui/progress";
import { 
  Shield, 
  AlertTriangle, 
  CheckCircle, 
  XCircle, 
  Activity, 
  Target,
  Database,
  Zap,
  Brain,
  Globe,
  Server,
  Smartphone
} from "lucide-react";

interface Asset {
  id: number;
  type: string;
  env: string;
  target_url?: string;
  labels?: string[];
  created_at: string;
}

interface Finding {
  id: number;
  severity: string;
  description: string;
  vuln_ref?: string;
  evidence_ref?: string;
  risk_score?: number;
}

interface Run {
  id: number;
  status: string;
  findings: Finding[];
  evidence: string[];
}

interface FeedStatus {
  sources: Array<{
    name: string;
    last_ingested: string;
    is_active: boolean;
    ingestion_frequency: string;
  }>;
  total_vulns: number;
  total_ttps: number;
  total_mitigations: number;
  total_templates: number;
}

const Dashboard = () => {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [feedStatus, setFeedStatus] = useState<FeedStatus | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const fetchDashboardData = async () => {
    try {
      const [assetsRes, runsRes, feedsRes] = await Promise.all([
        fetch('/api/assets'),
        fetch('/api/simulations'),
        fetch('/api/feeds/ingest/status')
      ]);

      if (assetsRes.ok) {
        const assetsData = await assetsRes.json();
        setAssets(assetsData);
      }

      if (feedsRes.ok) {
        const feedsData = await feedsRes.json();
        setFeedStatus(feedsData);
      }

      // Mock runs data for now
      setRuns([
        {
          id: 1,
          status: "completed",
          findings: [
            {
              id: 1,
              severity: "high",
              description: "SQL injection vulnerability detected",
              vuln_ref: "OWASP_A03_001",
              risk_score: 9
            },
            {
              id: 2,
              severity: "medium",
              description: "Information disclosure in error messages",
              vuln_ref: "OWASP_A05_001",
              risk_score: 6
            }
          ],
          evidence: []
        }
      ]);

    } catch (error) {
      console.error('Error fetching dashboard data:', error);
    } finally {
      setLoading(false);
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'destructive';
      case 'high': return 'destructive';
      case 'medium': return 'default';
      case 'low': return 'secondary';
      default: return 'outline';
    }
  };

  const getAssetIcon = (type: string) => {
    switch (type) {
      case 'web': return <Globe className="h-4 w-4" />;
      case 'api': return <Server className="h-4 w-4" />;
      case 'mobile': return <Smartphone className="h-4 w-4" />;
      case 'llm': return <Brain className="h-4 w-4" />;
      default: return <Target className="h-4 w-4" />;
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="text-center">
          <Activity className="h-8 w-8 animate-spin mx-auto mb-4" />
          <p>Loading dashboard...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background">
      <div className="container mx-auto px-4 py-8">
        <div className="mb-8">
          <h1 className="text-3xl font-bold">Viva Dashboard</h1>
          <p className="text-muted-foreground">Super-Intelligent Defenses against Autonomous Attacks</p>
        </div>

        {/* Status Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Total Assets</CardTitle>
              <Target className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{assets.length}</div>
              <p className="text-xs text-muted-foreground">
                {assets.filter(a => a.type === 'web').length} web, {assets.filter(a => a.type === 'api').length} API
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Threat Intelligence</CardTitle>
              <Database className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{feedStatus?.total_vulns || 0}</div>
              <p className="text-xs text-muted-foreground">
                {feedStatus?.total_templates || 0} test templates
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Active Scans</CardTitle>
              <Zap className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{runs.length}</div>
              <p className="text-xs text-muted-foreground">
                {runs.filter(r => r.status === 'completed').length} completed
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Security Score</CardTitle>
              <Shield className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">85%</div>
              <Progress value={85} className="mt-2" />
            </CardContent>
          </Card>
        </div>

        {/* Main Content */}
        <Tabs defaultValue="assets" className="space-y-6">
          <TabsList>
            <TabsTrigger value="assets">Assets</TabsTrigger>
            <TabsTrigger value="scans">Scans</TabsTrigger>
            <TabsTrigger value="findings">Findings</TabsTrigger>
            <TabsTrigger value="intelligence">Threat Intelligence</TabsTrigger>
          </TabsList>

          <TabsContent value="assets" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Registered Assets</CardTitle>
                <CardDescription>Assets under security monitoring</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Type</TableHead>
                      <TableHead>Environment</TableHead>
                      <TableHead>URL</TableHead>
                      <TableHead>Labels</TableHead>
                      <TableHead>Created</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {assets.map((asset) => (
                      <TableRow key={asset.id}>
                        <TableCell>
                          <div className="flex items-center space-x-2">
                            {getAssetIcon(asset.type)}
                            <span className="capitalize">{asset.type}</span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{asset.env}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-sm">
                          {asset.target_url || 'N/A'}
                        </TableCell>
                        <TableCell>
                          <div className="flex space-x-1">
                            {asset.labels?.map((label) => (
                              <Badge key={label} variant="secondary" className="text-xs">
                                {label}
                              </Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>
                          {new Date(asset.created_at).toLocaleDateString()}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="scans" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Scan Results</CardTitle>
                <CardDescription>Recent security scan executions</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Run ID</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Findings</TableHead>
                      <TableHead>Severity</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {runs.map((run) => (
                      <TableRow key={run.id}>
                        <TableCell className="font-mono">#{run.id}</TableCell>
                        <TableCell>
                          <div className="flex items-center space-x-2">
                            {run.status === 'completed' ? (
                              <CheckCircle className="h-4 w-4 text-green-500" />
                            ) : (
                              <XCircle className="h-4 w-4 text-red-500" />
                            )}
                            <span className="capitalize">{run.status}</span>
                          </div>
                        </TableCell>
                        <TableCell>{run.findings.length}</TableCell>
                        <TableCell>
                          {run.findings.length > 0 && (
                            <Badge variant={getSeverityColor(run.findings[0].severity)}>
                              {run.findings[0].severity}
                            </Badge>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="findings" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Security Findings</CardTitle>
                <CardDescription>Vulnerabilities and security issues detected</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {runs.flatMap(run => run.findings).map((finding) => (
                    <Alert key={finding.id}>
                      <AlertTriangle className="h-4 w-4" />
                      <AlertDescription>
                        <div className="flex items-center justify-between">
                          <div>
                            <Badge variant={getSeverityColor(finding.severity)} className="mb-2">
                              {finding.severity.toUpperCase()}
                            </Badge>
                            <p className="font-medium">{finding.description}</p>
                            {finding.vuln_ref && (
                              <p className="text-sm text-muted-foreground mt-1">
                                Reference: {finding.vuln_ref}
                              </p>
                            )}
                          </div>
                          {finding.risk_score && (
                            <div className="text-right">
                              <div className="text-2xl font-bold">{finding.risk_score}</div>
                              <div className="text-xs text-muted-foreground">Risk Score</div>
                            </div>
                          )}
                        </div>
                      </AlertDescription>
                    </Alert>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="intelligence" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Threat Intelligence Status</CardTitle>
                <CardDescription>Knowledge graph and feed ingestion status</CardDescription>
              </CardHeader>
              <CardContent>
                {feedStatus && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    <div>
                      <h4 className="font-medium mb-4">Knowledge Graph</h4>
                      <div className="space-y-2">
                        <div className="flex justify-between">
                          <span>Vulnerabilities</span>
                          <span className="font-mono">{feedStatus.total_vulns}</span>
                        </div>
                        <div className="flex justify-between">
                          <span>MITRE ATT&CK Techniques</span>
                          <span className="font-mono">{feedStatus.total_ttps}</span>
                        </div>
                        <div className="flex justify-between">
                          <span>Mitigations</span>
                          <span className="font-mono">{feedStatus.total_mitigations}</span>
                        </div>
                        <div className="flex justify-between">
                          <span>Test Templates</span>
                          <span className="font-mono">{feedStatus.total_templates}</span>
                        </div>
                      </div>
                    </div>
                    <div>
                      <h4 className="font-medium mb-4">Feed Sources</h4>
                      <div className="space-y-2">
                        {feedStatus.sources.map((source) => (
                          <div key={source.name} className="flex justify-between items-center">
                            <span className="capitalize">{source.name.replace('_', ' ')}</span>
                            <div className="flex items-center space-x-2">
                              {source.is_active ? (
                                <CheckCircle className="h-4 w-4 text-green-500" />
                              ) : (
                                <XCircle className="h-4 w-4 text-red-500" />
                              )}
                              <span className="text-sm text-muted-foreground">
                                {source.last_ingested ? 
                                  new Date(source.last_ingested).toLocaleDateString() : 
                                  'Never'
                                }
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
};

export default Dashboard;
