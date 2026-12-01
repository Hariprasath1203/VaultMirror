function VaultMirror_DigitalTwin(varargin)
% =========================================================================
%  VaultMirror : Digital Twin-Based Cybersecurity Testing Framework
%                for Financial / Banking Systems
% -------------------------------------------------------------------------
%  Compatible with MATLAB R2021a/b and R2024a/b (and GNU Octave 8+).
%  NO toolbox required - every algorithm (pre-processing, PCA, Fisher
%  ranking, Softmax Regression, k-NN, Gaussian Naive Bayes, MLP Neural
%  Network, Random Forest, ROC, forecasting) is implemented in base MATLAB.
%
%  HOW TO RUN
%     >> VaultMirror_DigitalTwin
%     1. Click "RUN COMPLETE PIPELINE"  (or run steps 1..7 one by one)
%     2. Every stage opens in its own tab (7 tabs + Dashboard tab)
%     3. Click "DOWNLOAD OUTPUT REPORT" -> choose the folder/file name ->
%        a complete HTML report (all graphs embedded) + CSV result files
%        are saved at the chosen location.
%
%  DATASETS
%     On first run 15 CSV datasets are created in the sub-folder
%     "VaultMirror_Datasets" next to this file. Clicking "1. Data
%     Collection" opens that folder: select ONE dataset and every stage,
%     the dashboard and the report are produced for that dataset alone.
%     Every dataset contains Normal traffic plus all six attack types
%     (DDoS, Ransomware, Phishing, Credential Stuffing, Insider Threat,
%     API Exploitation) in a different mix. They are synthetic records
%     that follow the schema of well-known public Kaggle cyber-security
%     and financial-fraud datasets (NSL-KDD, CIC-IDS2017, UNSW-NB15,
%     CSE-CIC-IDS2018, Credit Card Fraud ULB, PaySim, Phishing Websites,
%     Ransomware, RBA login, CERT insider, API access behaviour,
%     TON_IoT/BoT-IoT, Cyber Security Attacks, IoT-23, Bank Account Fraud).
%     Your own CSV can be used too: columns named as in vmConst() (any
%     subset) and a last column named attack_label.
% =========================================================================

C = vmConst();
if nargin >= 1 && ischar(varargin{1}) && strcmpi(varargin{1}, 'selftest')
    % Non-interactive self test: VaultMirror_DigitalTwin('selftest', 'out.html')
    fig = vmBuildGUI(C);
    S = getappdata(fig,'S');
    S.autoFile = '*first*';
    if nargin >= 3, S.autoFile = varargin{3}; end
    setappdata(fig,'S',S);
    for k = 1:7
        vmStep(fig, k);
    end
    outFile = fullfile(pwd, 'VaultMirror_SelfTest_Report.html');
    if nargin >= 2, outFile = varargin{2}; end
    vmReport(fig, outFile);
    return;
end
vmBuildGUI(C);
end

% =========================================================================
%                              CONSTANTS
% =========================================================================
function C = vmConst()
C.CLS = {'Normal','DDoS','Ransomware','Phishing','CredentialStuffing','InsiderThreat','APIExploit'};
C.CS  = {'Normal','DDoS','Ransom','Phish','CredStuff','Insider','API'};
C.K   = numel(C.CLS);
C.F = {'packet_rate','bytes_in','bytes_out','conn_count','failed_logins', ...
       'login_attempts','unique_src_ips','session_duration','cpu_util','mem_util', ...
       'file_write_rate','file_entropy','api_calls','api_error_rate','txn_amount', ...
       'txn_count','url_length','off_hours_access','priv_escalations','data_exfil_mb'};
C.FE = {'fail_ratio','exfil_ratio','traffic_intensity','api_abuse_index'};
C.FALL = [C.F, C.FE];
% feature type: 1 = log-normal, 2 = percentage, 3 = entropy (0-8), 4 = fraction
C.FT  = [1 1 1 1 1 1 1 1 2 2 1 3 1 4 1 1 1 4 1 1];
C.mu0 = [5.3 10.8 10.3 3.0 -0.2 1.4 1.6 5.7 -0.6 -0.2 2.3 0.3 3.9 -3.0 7.8 1.8 3.8 -2.0 -1.6 1.6];
C.sig = 0.55 * ones(1, 20);
C.roundIdx = [4 5 6 7 16 19];
% latent shifts (class x feature)
SH = zeros(7, 20);
SH(2, [1 2 4 7 9 8 13]) = [2.2 1.4 2.0 2.0 1.5 -1.0 0.8];          % DDoS
SH(3, [11 12 9 10 19 3]) = [2.2 1.8 1.0 1.0 1.5 0.6];              % Ransomware
SH(4, [17 5 3 8 6 18]) = [1.4 1.0 0.6 -0.6 0.6 0.6];               % Phishing
SH(5, [6 5 7 14 16 8]) = [2.2 2.4 1.4 1.0 0.6 -0.8];               % Credential stuffing
SH(6, [18 19 20 15 3 8]) = [2.0 1.6 2.0 1.2 1.0 0.6];              % Insider threat
SH(7, [13 14 3 17 4]) = [2.0 2.0 1.0 0.6 0.6];                     % API exploitation
C.SH = 1.65 * SH;
% feature groups (for 24 features)
C.GN = {'Network','Authentication','Host/Endpoint','API/Web','Transaction/Behaviour','Twin-Engineered'};
C.FG = [1 1 1 1 2 2 1 2 3 3 3 3 4 4 5 5 4 5 3 5 6 6 6 6];
% class colours
C.COL = [0.20 0.63 0.33; 0.85 0.20 0.20; 0.55 0.25 0.70; 0.95 0.55 0.10; ...
         0.15 0.45 0.80; 0.45 0.30 0.20; 0.10 0.70 0.75];
% ---- dataset definitions (reference schema names of public Kaggle datasets)
% name | reference schema | rows | class weights (7) | dropped features | separation | missing rate | label noise
d = {
 'NSL-KDD Network Intrusion',   'NSL-KDD (Kaggle)',                         1800, [.50 .14 .06 .07 .10 .06 .07], [15 16],  1.00, 0.030, 0.010
 'CIC-IDS2017 Traffic',         'CICIDS2017 (Kaggle)',                      2200, [.45 .18 .05 .06 .12 .05 .09], 15,       0.95, 0.025, 0.012
 'UNSW-NB15 Network',           'UNSW-NB15 (Kaggle)',                       2000, [.42 .12 .10 .06 .08 .10 .12], 16,       0.92, 0.030, 0.010
 'CSE-CIC-IDS2018 Traffic',     'CSE-CIC-IDS2018 (Kaggle)',                 2100, [.48 .15 .09 .05 .13 .04 .06], [],       1.05, 0.020, 0.008
 'Credit Card Fraud ULB',       'Credit Card Fraud Detection - ULB (Kaggle)',1600, [.55 .05 .05 .08 .12 .10 .05], [9 10],  0.98, 0.035, 0.010
 'PaySim Mobile Money',         'PaySim Synthetic Financial (Kaggle)',      1700, [.52 .05 .06 .10 .10 .12 .05], 9,        0.94, 0.030, 0.012
 'Phishing Websites',           'Web Page Phishing Detection (Kaggle)',     1500, [.50 .05 .05 .20 .08 .05 .07], [2 9 10], 1.02, 0.040, 0.008
 'Ransomware Behaviour',        'Ransomware Detection Data Set (Kaggle)',   1500, [.50 .06 .20 .05 .06 .07 .06], [15 16],  0.97, 0.030, 0.010
 'RBA Login Telemetry',         'Risk-Based Authentication Login (Kaggle)', 1800, [.50 .05 .05 .12 .18 .05 .05], 2,        0.93, 0.025, 0.012
 'CERT Insider Threat',         'CERT Insider Threat (Kaggle)',             1500, [.52 .05 .07 .05 .06 .20 .05], 16,       1.00, 0.030, 0.009
 'API Access Behaviour',        'API Access Behaviour Anomaly (Kaggle)',    1600, [.48 .06 .05 .06 .10 .05 .20], [9 15],   0.96, 0.035, 0.011
 'TON_IoT BoT-IoT Telemetry',   'TON_IoT / BoT-IoT (Kaggle)',               2000, [.44 .20 .12 .05 .07 .05 .07], [8 15 16],1.03, 0.020, 0.008
 'Cyber Security Attacks Bank', 'Cyber Security Attacks (Kaggle)',          1800, [.40 .12 .08 .12 .08 .08 .12], [],       0.90, 0.030, 0.012
 'IoT-23 Network Captures',     'IoT-23 Malware Captures (Kaggle)',         1700, [.46 .16 .10 .05 .09 .05 .09], 15,       0.99, 0.025, 0.010
 'Bank Account Fraud NeurIPS',  'Bank Account Fraud NeurIPS 2022 (Kaggle)', 1600, [.54 .05 .05 .09 .13 .09 .05], [9 10],   0.95, 0.030, 0.011
 };
C.DSDEF = d;
% ---- digital twin scenario parameters (for attack classes 2..7)
C.SCN      = C.CLS(2:7);
C.ramp     = [2 5 8 4 12 5];
C.amax     = [1.0 1.0 0.95 1.0 0.85 1.0];
C.resp     = [4 8 6 3 12 5];
C.restore  = [6 25 10 5 15 8];
C.minAvail = [35 20 85 80 90 60];
C.lossRate = [12000 30000 5000 8000 15000 10000];
C.reduce   = [0.60 0.65 0.55 0.70 0.50 0.60];
C.COMP = {'Core Banking Server','Transaction Database','Network & Firewall', ...
          'Authentication Service','Payment/Open API Gateway','Customer Web Portal'};
C.COMPS = {'CoreSrv','TxnDB','Network','Auth','API-GW','Portal'};
C.IM = [0.6 0.2 1.0 0.4 0.8 0.9;
        1.0 1.0 0.3 0.3 0.4 0.4;
        0.2 0.3 0.2 0.9 0.3 0.8;
        0.2 0.3 0.2 1.0 0.5 0.7;
        0.6 1.0 0.2 0.5 0.6 0.2;
        0.4 0.7 0.3 0.4 1.0 0.5];
C.MIT = {
 'Upstream DDoS scrubbing, rate limiting, auto-scaling of web tier and WAF geo/bot rules'
 'Immutable offline backups, EDR behavioural blocking, micro-segmentation of database tier'
 'FIDO2/MFA for all users, DMARC/SPF/DKIM, phishing-awareness simulations, URL sandboxing'
 'Breached-password screening, adaptive MFA, bot management and login-velocity limits'
 'UEBA monitoring, least privilege + PAM, DLP on exports, maker-checker for high-value transfers'
 'API gateway schema validation, OAuth2 scopes, per-client rate limits, API inventory and pentest'
 };
C.TABS = {'1. Data Collection','2. Data Pre-processing','3. Feature Extraction', ...
          '4. Classification','5. Analysis (Twin Attack Simulation)','6. Prediction', ...
          '7. Output','8. Dashboard'};
end

% =========================================================================
%                                 GUI
% =========================================================================
function fig = vmBuildGUI(C)
fig = figure('Name','VaultMirror - Digital Twin Cyber Resilience Testing Framework', ...
    'NumberTitle','off','MenuBar','none','ToolBar','figure','Units','normalized', ...
    'Position',[0.02 0.05 0.96 0.86],'Color',[0.93 0.94 0.97]);
H = struct();
H.title = uicontrol('Parent',fig,'Style','text','Units','normalized', ...
    'Position',[0.165 0.945 0.83 0.05],'FontSize',14,'FontWeight','bold', ...
    'ForegroundColor',[1 1 1],'BackgroundColor',[0.07 0.16 0.33], ...
    'String','VaultMirror : Digital Twin-Based Cybersecurity Testing for Financial Systems');
pnl = uipanel('Parent',fig,'Units','normalized','Position',[0.004 0.01 0.156 0.985], ...
    'Title','Control Center','FontWeight','bold','FontSize',10,'BackgroundColor',[0.86 0.89 0.95]);
lbl = {'1. Data Collection (Select Dataset)','2. Pre-processing','3. Feature Extraction','4. Classification', ...
       '5. Twin Attack Analysis','6. Prediction','7. Output'};
y = 0.93;
for k = 1:7
    H.btn(k) = uicontrol('Parent',pnl,'Style','pushbutton','Units','normalized', ...
        'Position',[0.06 y 0.88 0.045],'String',lbl{k},'FontSize',8.5,'FontWeight','bold', ...
        'BackgroundColor',[0.97 0.97 1],'Callback',@(s,e) vmStep(fig,k));
    y = y - 0.052;
end
H.btnAll = uicontrol('Parent',pnl,'Style','pushbutton','Units','normalized', ...
    'Position',[0.06 y-0.01 0.88 0.055],'String','RUN COMPLETE PIPELINE','FontSize',9.5, ...
    'FontWeight','bold','ForegroundColor',[1 1 1],'BackgroundColor',[0.10 0.45 0.25], ...
    'Callback',@(s,e) vmRunAll(fig));
y = y - 0.075;
H.btnRep = uicontrol('Parent',pnl,'Style','pushbutton','Units','normalized', ...
    'Position',[0.06 y 0.88 0.055],'String','DOWNLOAD OUTPUT REPORT','FontSize',9.5, ...
    'FontWeight','bold','ForegroundColor',[1 1 1],'BackgroundColor',[0.75 0.20 0.15], ...
    'Callback',@(s,e) vmReport(fig, ''));
y = y - 0.065;
uicontrol('Parent',pnl,'Style','pushbutton','Units','normalized','Position',[0.06 y 0.88 0.042], ...
    'String','Load Dataset Folder...','FontSize',8.5,'Callback',@(s,e) vmChooseFolder(fig));
y = y - 0.048;
uicontrol('Parent',pnl,'Style','pushbutton','Units','normalized','Position',[0.06 y 0.88 0.042], ...
    'String','Regenerate 15 Datasets','FontSize',8.5,'Callback',@(s,e) vmRegenerate(fig));
y = y - 0.04;
uicontrol('Parent',pnl,'Style','text','Units','normalized','Position',[0.06 y-0.005 0.88 0.03], ...
    'String','Status log','FontWeight','bold','BackgroundColor',[0.86 0.89 0.95]);
H.log = uicontrol('Parent',pnl,'Style','listbox','Units','normalized', ...
    'Position',[0.04 0.01 0.92 y-0.015],'FontSize',8,'String',{'Ready.'},'BackgroundColor',[1 1 1]);

H.tg = uitabgroup('Parent',fig,'Units','normalized','Position',[0.163 0.005 0.834 0.935]);
for k = 1:8
    H.tab(k) = uitab('Parent',H.tg,'Title',C.TABS{k},'BackgroundColor',[0.97 0.97 0.99]);
end
for k = 1:7
    H.tbl(k) = uitable('Parent',H.tab(k),'Units','normalized','Position',[0.004 0.50 0.29 0.495], ...
        'Data',{'Run this stage to populate'},'ColumnName',{'Info'},'FontSize',8);
    H.txt(k) = uicontrol('Parent',H.tab(k),'Style','listbox','Units','normalized', ...
        'Position',[0.004 0.005 0.29 0.485],'FontSize',8.5,'BackgroundColor',[1 1 1], ...
        'String',{['Stage: ' C.TABS{k}], 'Click the corresponding button to run.'});
    H.ax{k} = vmMakeAxesGrid(H.tab(k), [0.30 0.0 0.70 1.0], 2, 3);
end
% Dashboard
tileLbl = {'Selected Dataset','Best Model','Ensemble Accuracy','Avg Detection Time', ...
           'Avg Recovery Time','Avg Cyber Resilience','Security Posture','Critical+High Findings'};
tileCol = [0.10 0.30 0.60; 0.35 0.20 0.55; 0.10 0.50 0.30; 0.80 0.45 0.05; ...
           0.65 0.25 0.20; 0.05 0.50 0.60; 0.15 0.20 0.35; 0.75 0.15 0.15];
for k = 1:8
    H.tile(k) = uicontrol('Parent',H.tab(8),'Style','text','Units','normalized', ...
        'Position',[0.005+(k-1)*0.1245 0.875 0.12 0.12],'FontSize',10,'FontWeight','bold', ...
        'ForegroundColor',[1 1 1],'BackgroundColor',tileCol(k,:),'String',{'--','',tileLbl{k}});
end
H.tileLbl = tileLbl;
H.verdict = uicontrol('Parent',H.tab(8),'Style','text','Units','normalized', ...
    'Position',[0.005 0.835 0.99 0.035],'FontSize',10,'FontWeight','bold', ...
    'BackgroundColor',[0.90 0.93 0.98],'String','Run the complete pipeline to populate the dashboard.');
H.ax{8} = vmMakeAxesGrid(H.tab(8), [0.0 0.0 1.0 0.83], 2, 3);

S = struct();
S.ready = false(1,7);
S.C = C;
here = fileparts(mfilename('fullpath'));
if isempty(here), here = pwd; end
S.dataDir = fullfile(here, 'VaultMirror_Datasets');
setappdata(fig,'H',H);
setappdata(fig,'S',S);
vmLog(fig, ['Dataset folder: ' S.dataDir]);
end

function ax = vmMakeAxesGrid(parent, region, nr, nc)
ax = zeros(1, nr*nc);
w = region(3)/nc; h = region(4)/nr; i = 0;
for r = 1:nr
    for c = 1:nc
        i = i + 1;
        x0 = region(1) + (c-1)*w; y0 = region(2) + region(4) - r*h;
        ax(i) = axes('Parent',parent,'Units','normalized', ...
            'Position',[x0+0.042*w/0.233 y0+0.10*h/0.5 w-0.06*w/0.233 h-0.17*h/0.5],'FontSize',7.5);
        box(ax(i),'on');
    end
end
end

function vmLog(fig, msg)
H = getappdata(fig,'H');
s = get(H.log,'String');
if ischar(s), s = cellstr(s); end
s{end+1} = [datestr(now,'HH:MM:SS') '  ' msg];
set(H.log,'String',s,'Value',numel(s));
drawnow;
end

function vmChooseFolder(fig)
S = getappdata(fig,'S');
p = uigetdir(S.dataDir, 'Select folder containing VaultMirror CSV datasets');
if isequal(p,0), return; end
S.dataDir = p; S.ready(:) = false;
setappdata(fig,'S',S);
vmLog(fig, ['Dataset folder set to: ' p]);
vmStep(fig, 1);
end

function vmRegenerate(fig)
S = getappdata(fig,'S');
vmGenerateDatasets(S.dataDir, S.C);
S.ready(:) = false;
setappdata(fig,'S',S);
vmLog(fig, '15 datasets regenerated. Click 1. Data Collection to select one.');
end

function vmRunAll(fig)
for k = 1:7
    ok = vmStep(fig, k);
    if ~ok, return; end
end
H = getappdata(fig,'H');
try, set(H.tg,'SelectedTab',H.tab(8)); catch, end
vmLog(fig, 'Complete pipeline finished. Dashboard updated.');
end

function ok = vmStep(fig, k)
ok = true;
S = getappdata(fig,'S');
set(fig,'Pointer','watch'); drawnow;
try
    for j = 1:k
        if j < k && S.ready(j), continue; end
        vmLog(fig, ['Running stage ' num2str(j) ' ...']);
        t0 = clock;
        switch j
            case 1, S = vmS1_Collect(S);
            case 2, S = vmS2_Preprocess(S);
            case 3, S = vmS3_Features(S);
            case 4, S = vmS4_Classify(S);
            case 5, S = vmS5_Analysis(S);
            case 6, S = vmS6_Predict(S);
            case 7, S = vmS7_Output(S);
        end
        S.ready(j) = true;
        S.ready(j+1:end) = false;
        setappdata(fig,'S',S);
        if j == 1, vmClearTabs(fig, 2); end
        vmDrawTab(fig, j);
        vmLog(fig, sprintf('Stage %d done (%.1f s).', j, etime(clock,t0)));
    end
    if k == 7, vmDrawTab(fig, 8); end
    H = getappdata(fig,'H');
    try, set(H.tg,'SelectedTab',H.tab(k)); catch, end
catch err
    ok = false;
    if strcmp(err.identifier, 'VM:cancel')
        vmLog(fig, 'Dataset selection cancelled.');
    else
        vmLog(fig, ['ERROR: ' err.message]);
        errordlg(['Stage ' num2str(k) ' failed: ' err.message], 'VaultMirror');
    end
end
set(fig,'Pointer','arrow');
end

function vmClearTabs(fig, from)
H = getappdata(fig,'H');
for k = from:8
    for i = 1:numel(H.ax{k})
        try, legend(H.ax{k}(i),'off'); catch, end
        cla(H.ax{k}(i),'reset');
    end
    if k <= 7
        set(H.tbl(k),'ColumnName',{'Info'},'Data',{'New dataset selected - run this stage'});
        set(H.txt(k),'String',{'New dataset selected.','Run this stage (or RUN COMPLETE PIPELINE).'},'Value',1);
    else
        for i = 1:8, set(H.tile(i),'String',{'--','',H.tileLbl{i}}); end
        set(H.verdict,'String','Run the complete pipeline to populate the dashboard.');
    end
end
end

function vmDrawTab(fig, k)
S = getappdata(fig,'S');
H = getappdata(fig,'H');
specs = vmSpecs(k);
for i = 1:numel(specs)
    ax = H.ax{k}(i);
    try, legend(ax,'off'); catch, end
    cla(ax,'reset');
    try
        feval(specs{i}{2}, ax, S);
    catch err
        cla(ax,'reset');
        text(0.5,0.5,['Plot error: ' err.message],'Parent',ax,'HorizontalAlignment','center','Units','normalized');
    end
end
if k <= 7
    [cn, dt] = vmTabTable(k, S);
    set(H.tbl(k),'ColumnName',cn,'Data',dt);
    set(H.txt(k),'String',vmTabSummary(k, S),'Value',1);
else
    v = vmTiles(S);
    for i = 1:8
        set(H.tile(i),'String',{v{i,1}, v{i,2}, H.tileLbl{i}});
    end
    set(H.verdict,'String',S.out.verdict);
end
drawnow;
end

% =========================================================================
%                     STAGE 1 : DATA COLLECTION
% =========================================================================
function S = vmS1_Collect(S)
C = S.C;
if ~exist(S.dataDir,'dir') || isempty(dir(fullfile(S.dataDir,'*.csv')))
    vmGenerateDatasets(S.dataDir, C);
end
auto = '';
if isfield(S,'autoFile'), auto = S.autoFile; end
if ~isempty(auto)
    if strcmp(auto, '*first*')
        L = dir(fullfile(S.dataDir,'*.csv')); [~, o] = sort({L.name}); L = L(o);
        file = fullfile(S.dataDir, L(1).name);
    else
        file = auto;
    end
else
    [fn, pth] = uigetfile(fullfile(S.dataDir, '*.csv'), 'VaultMirror - Select ONE dataset to analyse');
    if isequal(fn, 0), error('VM:cancel', 'No dataset selected.'); end
    file = fullfile(pth, fn);
end
[Xd, lab, names] = vmReadCSV(file);
if isempty(Xd), error('File %s is not a valid VaultMirror CSV (needs feature columns + attack_label).', file); end
map = zeros(1, numel(names));
for j = 1:numel(names)
    m = find(strcmp(C.F, strtrim(names{j})));
    if ~isempty(m), map(j) = m; end
end
if ~any(map), error('No known feature columns found in %s', file); end
yy = zeros(numel(lab),1);
for i = 1:numel(lab), yy(i) = vmMapLabel(lab{i}, C); end
keep = yy > 0;
if sum(keep) < 50, error('Too few labelled rows in %s', file); end
X = nan(sum(keep), 20);
X(:, map(map>0)) = Xd(keep, map>0);
y = yy(keep);
cc = accumarray(y, 1, [C.K 1])';
if cc(1) == 0 || sum(cc > 0) < 2
    error('Dataset must contain Normal records and at least one attack class.');
end
pres = false(1,20); pres(map(map>0)) = true;
[~, nm] = fileparts(file);
D.short = regexprep(nm, '^DS\d+_', '');
D.name = strrep(D.short, '_', ' ');
D.ref = 'User supplied CSV';
for q = 1:size(C.DSDEF,1)
    if strcmpi(strrep(C.DSDEF{q,1},' ','_'), D.short), D.ref = C.DSDEF{q,2}; end
end
D.file = file;
D.X = X; D.y = y; D.ds = ones(numel(y),1); D.P = pres; D.nds = 1;
D.classCount = cc;
D.nFeat = sum(pres);
D.missPerFeat = sum(isnan(X), 1); D.missPerFeat(~pres) = 0;
D.missTotal = sum(D.missPerFeat);
S.D = D;
end

function c = vmMapLabel(s, C)
s = lower(strtrim(s));
c = find(strcmpi(C.CLS, s));
if ~isempty(c), c = c(1); return; end
c = 0;
if ~isempty(regexp(s,'normal|benign|legit|genuine','once')), c = 1;
elseif ~isempty(regexp(s,'ddos|dos|flood','once')), c = 2;
elseif ~isempty(regexp(s,'ransom|backdoor|worm|malware|infiltration','once')), c = 3;
elseif ~isempty(regexp(s,'phish','once')), c = 4;
elseif ~isempty(regexp(s,'brute|credential|patator|stuff|takeover','once')), c = 5;
elseif ~isempty(regexp(s,'insider|fraud|u2r','once')), c = 6;
elseif ~isempty(regexp(s,'api|sql|xss|inject|web|exploit','once')), c = 7;
end
end

function vmGenerateDatasets(folder, C)
if ~exist(folder,'dir'), mkdir(folder); end
vmSeed(2026);
for q = 1:size(C.DSDEF,1)
    n = C.DSDEF{q,3}; w = C.DSDEF{q,4}; feat = setdiff(1:20, C.DSDEF{q,5});
    sepf = C.DSDEF{q,6}; missR = C.DSDEF{q,7}; noiseR = C.DSDEF{q,8};
    cnt = floor(w/sum(w)*n); cnt(1) = cnt(1) + n - sum(cnt);
    R = []; lab = [];
    for c = 1:C.K
        if cnt(c) == 0, continue; end
        R = [R; vmSampleRaw(C, c, sepf*ones(cnt(c),1))]; %#ok<AGROW>
        lab = [lab; c*ones(cnt(c),1)]; %#ok<AGROW>
    end
    % label noise
    nz = rand(n,1) < noiseR;
    lab(nz) = randi(C.K, sum(nz), 1);
    R = R(:, feat);
    % outliers 1 % (log-type features only)
    lt = find(C.FT(feat) == 1);
    om = rand(size(R)) < 0.01; om(:, setdiff(1:numel(feat), lt)) = false;
    R(om) = R(om) .* (8 + 12*rand(sum(om(:)),1));
    % missing values
    R(rand(size(R)) < missR) = NaN;
    % duplicates 2 %
    nd = round(0.02*n); di = randi(n, nd, 1);
    R = [R; R(di,:)]; lab = [lab; lab(di)]; %#ok<AGROW>
    o = randperm(size(R,1)); R = R(o,:); lab = lab(o);
    fname = fullfile(folder, sprintf('DS%02d_%s.csv', q, strrep(C.DSDEF{q,1},' ','_')));
    vmWriteCSV(fname, R, lab, C.F(feat), C.CLS);
end
end

function R = vmTwinSample(S, cls, a)
% Digital twin sampler: blends observed Normal records of the selected dataset
% with records of attack class 'cls' at intensity a (0..1).
X = S.PR.X; y = S.PR.y; C = S.C; n = numel(a); a = a(:);
iN = find(y == 1); iA = find(y == cls);
if isempty(iA), iA = iN; end
B = X(iN(randi(numel(iN), n, 1)), :);
T = X(iA(randi(numel(iA), n, 1)), :);
lg = C.FT == 1;
A1 = repmat(a, 1, sum(lg)); A2 = repmat(a, 1, sum(~lg));
R = B;
R(:,lg)  = expm1((1-A1).*log1p(max(B(:,lg),0)) + A1.*log1p(max(T(:,lg),0)));
R(:,~lg) = (1-A2).*B(:,~lg) + A2.*T(:,~lg);
R = R .* exp(0.04*randn(size(R)));
end

function R = vmSampleRaw(C, cls, a)
% a : n x 1 attack intensity (0 = normal behaviour, 1 = full attack)
n = numel(a);
Z = repmat(C.mu0, n, 1) + a(:) * C.SH(cls,:) + randn(n,20) .* repmat(C.sig*(1+0.2*(cls>1)), n, 1);
R = vmLatentToRaw(Z, C);
end

function R = vmLatentToRaw(Z, C)
R = Z;
i1 = C.FT == 1; R(:,i1) = exp(Z(:,i1));
i2 = C.FT == 2; R(:,i2) = 100 ./ (1 + exp(-Z(:,i2)));
i3 = C.FT == 3; R(:,i3) = 8 ./ (1 + exp(-Z(:,i3)));
i4 = C.FT == 4; R(:,i4) = 1 ./ (1 + exp(-Z(:,i4)));
R(:,C.roundIdx) = round(R(:,C.roundIdx));
end

function vmWriteCSV(fname, R, lab, names, cls)
fid = fopen(fname, 'w');
if fid < 0, error('Cannot write %s', fname); end
fprintf(fid, '%s', 'record_id');
fprintf(fid, ',%s', names{:});
fprintf(fid, ',attack_label\n');
for i = 1:size(R,1)
    s = sprintf(',%.6g', R(i,:));
    s = strrep(s, 'NaN', '');
    fprintf(fid, '%d%s,%s\n', i, s, cls{lab(i)});
end
fclose(fid);
end

function [X, lab, names] = vmReadCSV(fname)
X = []; lab = {}; names = {};
fid = fopen(fname, 'r');
if fid < 0, return; end
hdr = fgetl(fid);
if ~ischar(hdr), fclose(fid); return; end
hdr = strrep(hdr, char(13), '');
cols = strtrim(strsplit(hdr, ','));
li = find(strcmpi(cols, 'attack_label') | strcmpi(cols, 'label') | strcmpi(cols, 'class'), 1);
if isempty(li) || li ~= numel(cols), fclose(fid); return; end
nNum = numel(cols) - 1;
fmt = [repmat('%f', 1, nNum) '%s'];
Cc = textscan(fid, fmt, 'Delimiter', ',', 'EmptyValue', NaN);
fclose(fid);
n = min(cellfun(@numel, Cc));
X = zeros(n, nNum);
for j = 1:nNum, X(:,j) = Cc{j}(1:n); end
lab = Cc{end}(1:n);
names = cols(1:nNum);
% drop record id
keep = ~strcmpi(names, 'record_id');
X = X(:, keep); names = names(keep);
end

% =========================================================================
%                     STAGE 2 : PRE-PROCESSING
% =========================================================================
function S = vmS2_Preprocess(S)
C = S.C; D = S.D; vmSeed(7);
X = D.X; y = D.y; ds = D.ds;
N0 = size(X,1);
% 1) duplicate removal
key = X; key(isnan(key)) = -1e9;
[~, ia] = unique([key y ds], 'rows', 'first'); ia = sort(ia);
nDup = N0 - numel(ia);
X = X(ia,:); y = y(ia); ds = ds(ia);
N1 = size(X,1);
pres = D.P(ds,:);
% 2) missing values
missInj = sum(isnan(X) & pres, 1);
missStruct = sum(~pres, 1);
for d = 1:D.nds
    r = ds == d;
    for j = find(D.P(d,:))
        v = X(r,j); m = isnan(v);
        if any(m), v(m) = vmMedian(v(~m)); X(r,j) = v; end
    end
end
for j = 1:20
    ref = X(pres(:,j) & y == 1, j);
    if isempty(ref), ref = X(pres(:,j), j); end
    if isempty(ref), fill = vmLatentToRaw(C.mu0, C); fill = fill(j); else, fill = vmMedian(ref); end
    X(~pres(:,j), j) = fill;
end
Xbefore = X;
% 3) outlier capping (P1 - P99 winsorisation)
PP.lo = zeros(1,20); PP.hi = zeros(1,20);
for j = 1:20
    PP.lo(j) = vmPrctile(X(pres(:,j),j), 1);
    PP.hi(j) = vmPrctile(X(pres(:,j),j), 99);
end
nOut = sum(X < repmat(PP.lo,size(X,1),1) | X > repmat(PP.hi,size(X,1),1), 1);
PP.FT = C.FT;
% 4) transform + engineered features
XT = vmTransform(X, PP);
% 5) stratified split 60/10/30
idTr = []; idVa = []; idTe = [];
for c = 1:C.K
    id = find(y == c); id = id(randperm(numel(id)));
    nTr = round(0.6*numel(id)); nVa = round(0.1*numel(id));
    idTr = [idTr; id(1:nTr)]; idVa = [idVa; id(nTr+1:nTr+nVa)]; idTe = [idTe; id(nTr+nVa+1:end)]; %#ok<AGROW>
end
PP.mu = mean(XT(idTr,:), 1);
PP.sd = std(XT(idTr,:), 0, 1); PP.sd(PP.sd < 1e-9) = 1;
Z = (XT - repmat(PP.mu,size(XT,1),1)) ./ repmat(PP.sd,size(XT,1),1);
R.N0 = N0; R.nDup = nDup; R.N1 = N1; R.missInj = missInj; R.missStruct = missStruct;
R.nOut = nOut; R.X = X; R.Xbefore = Xbefore; R.XT = XT; R.Z = Z; R.y = y; R.ds = ds;
R.idTr = idTr; R.idVa = idVa; R.idTe = idTe; R.PP = PP;
R.sdBefore = std(Xbefore, 0, 1); R.sdBefore = [R.sdBefore, std(XT(:,21:24),0,1)];
R.sdAfter = std(Z(idTr,:), 0, 1);
R.split = [accumarray(y(idTr),1,[C.K 1]), accumarray(y(idVa),1,[C.K 1]), accumarray(y(idTe),1,[C.K 1])];
S.PR = R;
end

function XT = vmTransform(X, PP)
n = size(X,1);
X = min(max(X, repmat(PP.lo,n,1)), repmat(PP.hi,n,1));
E = [X(:,5)./(X(:,6)+1), X(:,3)./(X(:,2)+1), X(:,1).*X(:,4)/1000, X(:,13).*X(:,14)];
XT = [X, E];
lg = [PP.FT == 1, true(1,4)];
XT(:,lg) = log1p(max(XT(:,lg), 0));
end

% =========================================================================
%                     STAGE 3 : FEATURE EXTRACTION
% =========================================================================
function S = vmS3_Features(S)
C = S.C; R = S.PR;
Z = R.Z(R.idTr,:); y = R.y(R.idTr);
nF = size(Z,2); mu = mean(Z,1);
num = zeros(1,nF); den = zeros(1,nF);
for c = 1:C.K
    Zc = Z(y==c,:); nc = size(Zc,1);
    if nc < 2, continue; end
    num = num + nc*(mean(Zc,1) - mu).^2;
    den = den + nc*var(Zc,0,1);
end
fs = num ./ (den + 1e-9);
[~, rk] = sort(fs, 'descend');
nSel = 16;
sel = sort(rk(1:nSel));
Zs = Z(:,sel);
Zc = Zs - repmat(mean(Zs,1), size(Zs,1), 1);
[~, Sg, V] = svd(Zc, 'econ');
ev = diag(Sg).^2; expl = 100*ev/sum(ev);
FX.fisher = fs; FX.rank = rk; FX.sel = sel; FX.nSel = nSel;
FX.corr = corrcoef(Zs); FX.expl = expl; FX.V = V;
FX.pcaScore = Zc * V(:,1:2); FX.pcaY = y;
top = rk(1:8);
FX.top8 = top;
FX.classMean = zeros(C.K, 8);
for c = 1:C.K, FX.classMean(c,:) = mean(Z(y==c, top), 1); end
g = zeros(1, numel(C.GN));
for j = sel, g(C.FG(j)) = g(C.FG(j)) + fs(j); end
FX.groupContrib = g;
S.FX = FX;
end

% =========================================================================
%                     STAGE 4 : CLASSIFICATION
% =========================================================================
function S = vmS4_Classify(S)
C = S.C; R = S.PR; FX = S.FX; K = C.K; vmSeed(11);
Xtr = R.Z(R.idTr, FX.sel); ytr = R.y(R.idTr);
Xva = R.Z(R.idVa, FX.sel); yva = R.y(R.idVa);
Xte = R.Z(R.idTe, FX.sel); yte = R.y(R.idTe);
names = {'Softmax Regression','k-NN (k=7)','Gaussian Naive Bayes','MLP Neural Network','Random Forest','VaultMirror Ensemble'};
M = struct(); tt = zeros(1,6);
tic; [M.sm, lossSM] = vmSoftmaxTrain(Xtr, ytr, K); tt(1) = toc;
tic; M.knn = vmKnnTrain(Xtr, ytr, 4000); tt(2) = toc;
tic; M.nb = vmNBTrain(Xtr, ytr, K); tt(3) = toc;
tic; [M.mlp, lossMLP] = vmMLPTrain(Xtr, ytr, K); tt(4) = toc;
tic; M.rf = vmRFTrain(Xtr, ytr, K, 40, 12, 3); tt(5) = toc;
M.K = K;
% validation -> ensemble weights
[~, Pv] = vmPredictAll(M, Xva, false);
va = zeros(1,5);
for m = 1:5, [~, p] = max(Pv{m}, [], 2); va(m) = mean(p == yva); end
w = exp(25*(va - max(va))); M.w = w / sum(w);
tic; [Pe, Pt] = vmPredictAll(M, Xte, true); tt(6) = toc + sum(tt(1:5));
Pt{6} = Pe;
res = zeros(6, 4); CMs = cell(1,6); PRF = cell(1,6);
for m = 1:6
    [~, p] = max(Pt{m}, [], 2);
    mt = vmMetrics(yte, p, K);
    res(m,:) = 100*[mt.acc mt.mP mt.mR mt.mF];
    CMs{m} = mt.CM; PRF{m} = [mt.P mt.R mt.F];
end
roc = cell(1,K); auc = zeros(1,K);
for k = 1:K, [roc{k}, auc(k)] = vmROC(Pe(:,k), yte == k); end
CL.names = names; CL.res = res; CL.time = tt; CL.CM = CMs{6}; CL.PRF = PRF{6};
CL.roc = roc; CL.auc = auc; CL.lossSM = lossSM; CL.lossMLP = lossMLP; CL.valAcc = va;
[~, b] = max(res(1:5,1)); CL.best = b;
CL.rfImp = M.rf.imp;
S.M = M; S.CL = CL;
end

function [Pe, P] = vmPredictAll(M, X, ens)
P = cell(1,5);
P{1} = vmSoftmaxProb(M.sm, X);
P{2} = vmKnnProb(M.knn, X, 7, M.K);
P{3} = vmNBProb(M.nb, X);
P{4} = vmMLPProb(M.mlp, X);
P{5} = vmRFProb(M.rf, X);
Pe = [];
if ens
    Pe = zeros(size(X,1), M.K);
    for m = 1:5, Pe = Pe + M.w(m)*P{m}; end
end
end

function Pe = vmPredictRaw(S, Xraw)
% full digital twin inference: raw telemetry -> probability per class
XT = vmTransform(Xraw, S.PR.PP);
n = size(XT,1);
Z = (XT - repmat(S.PR.PP.mu,n,1)) ./ repmat(S.PR.PP.sd,n,1);
Pe = vmPredictAll(S.M, Z(:, S.FX.sel), true);
end

% ---------- Softmax regression ----------
function [W, loss] = vmSoftmaxTrain(X, y, K)
n = size(X,1); Xb = [X ones(n,1)]; Y = vmOneHot(y, K);
W = zeros(size(Xb,2), K); it = 400; lr = 0.8; lam = 1e-3; loss = zeros(1,it);
for t = 1:it
    P = vmSoftmax(Xb*W);
    G = Xb'*(P - Y)/n; G(1:end-1,:) = G(1:end-1,:) + lam*W(1:end-1,:);
    W = W - lr*G;
    loss(t) = -mean(log(sum(P.*Y,2) + 1e-12));
end
end
function P = vmSoftmaxProb(W, X)
P = vmSoftmax([X ones(size(X,1),1)]*W);
end
function P = vmSoftmax(A)
A = A - repmat(max(A,[],2), 1, size(A,2));
E = exp(A); P = E ./ repmat(sum(E,2), 1, size(A,2));
end
function Y = vmOneHot(y, K)
Y = zeros(numel(y), K); Y(sub2ind(size(Y), (1:numel(y))', y(:))) = 1;
end

% ---------- k-NN ----------
function M = vmKnnTrain(X, y, nMax)
if size(X,1) > nMax, id = randperm(size(X,1), nMax); else, id = 1:size(X,1); end
M.X = X(id,:); M.y = y(id); M.n2 = sum(M.X.^2, 2);
end
function P = vmKnnProb(M, X, k, K)
n = size(X,1); P = zeros(n, K); bs = 500;
for s = 1:bs:n
    e = min(n, s+bs-1); B = X(s:e,:);
    D2 = repmat(sum(B.^2,2), 1, numel(M.y)) + repmat(M.n2', size(B,1), 1) - 2*B*M.X';
    [~, o] = sort(D2, 2); nb = M.y(o(:,1:k));
    if size(B,1) == 1, nb = nb(:)'; end
    for c = 1:K, P(s:e, c) = sum(nb == c, 2); end
end
P = (P + 0.1) ./ repmat(sum(P + 0.1, 2), 1, K);
end

% ---------- Gaussian Naive Bayes ----------
function M = vmNBTrain(X, y, K)
d = size(X,2); M.mu = zeros(K,d); M.v = ones(K,d); M.pr = zeros(1,K);
for c = 1:K
    Xc = X(y==c,:);
    if isempty(Xc), M.pr(c) = 1e-6; continue; end
    M.mu(c,:) = mean(Xc,1); M.v(c,:) = var(Xc,0,1) + 0.05; M.pr(c) = size(Xc,1)/size(X,1);
end
end
function P = vmNBProb(M, X)
n = size(X,1); K = numel(M.pr); L = zeros(n,K);
for c = 1:K
    D = (X - repmat(M.mu(c,:),n,1)).^2 ./ repmat(M.v(c,:),n,1);
    L(:,c) = -0.5*sum(D,2) - 0.5*sum(log(2*pi*M.v(c,:))) + log(M.pr(c));
end
P = vmSoftmax(L);
end

% ---------- MLP neural network ----------
function [M, loss] = vmMLPTrain(X, y, K)
[n, d] = size(X); Hn = 48; Y = vmOneHot(y, K);
M.W1 = randn(d,Hn)*sqrt(1/d); M.b1 = zeros(1,Hn);
M.W2 = randn(Hn,K)*sqrt(1/Hn); M.b2 = zeros(1,K);
ep = 80; bs = 128; lr = 0.05; mo = 0.9; lam = 1e-4; loss = zeros(1,ep);
vW1 = 0*M.W1; vb1 = 0*M.b1; vW2 = 0*M.W2; vb2 = 0*M.b2;
for e = 1:ep
    o = randperm(n);
    for s = 1:bs:n
        id = o(s:min(n,s+bs-1)); m = numel(id);
        A1 = tanh(X(id,:)*M.W1 + repmat(M.b1,m,1));
        P = vmSoftmax(A1*M.W2 + repmat(M.b2,m,1));
        dZ2 = (P - Y(id,:))/m;
        gW2 = A1'*dZ2 + lam*M.W2; gb2 = sum(dZ2,1);
        dA1 = (dZ2*M.W2') .* (1 - A1.^2);
        gW1 = X(id,:)'*dA1 + lam*M.W1; gb1 = sum(dA1,1);
        vW1 = mo*vW1 - lr*gW1; vb1 = mo*vb1 - lr*gb1;
        vW2 = mo*vW2 - lr*gW2; vb2 = mo*vb2 - lr*gb2;
        M.W1 = M.W1 + vW1; M.b1 = M.b1 + vb1; M.W2 = M.W2 + vW2; M.b2 = M.b2 + vb2;
    end
    P = vmMLPProb(M, X);
    loss(e) = -mean(log(sum(P.*Y,2) + 1e-12));
end
end
function P = vmMLPProb(M, X)
n = size(X,1);
P = vmSoftmax(tanh(X*M.W1 + repmat(M.b1,n,1))*M.W2 + repmat(M.b2,n,1));
end

% ---------- Random forest ----------
function RF = vmRFTrain(X, y, K, nT, maxD, minLeaf)
[n, d] = size(X); mtry = max(1, round(sqrt(d))); nb = min(n, 3000);
RF.trees = cell(1,nT); RF.imp = zeros(1,d); RF.K = K;
for t = 1:nT
    id = randi(n, nb, 1);
    [T, g] = vmTreeTrain(X(id,:), y(id), K, maxD, minLeaf, mtry);
    RF.trees{t} = T; RF.imp = RF.imp + g;
end
RF.imp = RF.imp / max(sum(RF.imp), eps);
end
function [T, gain] = vmTreeTrain(X, y, K, maxD, minLeaf, mtry)
[n, d] = size(X); cap = 2*n + 1;
feat = zeros(cap,1); thr = zeros(cap,1); Lc = zeros(cap,1); Rc = zeros(cap,1);
prob = zeros(cap,K); dep = zeros(cap,1); idxs = cell(cap,1); gain = zeros(1,d);
idxs{1} = (1:n)'; nn = 1; head = 1; y = y(:);
while head <= nn
    id = idxs{head}; yy = y(id); m = numel(id);
    cnt = accumarray(yy, 1, [K 1])';
    prob(head,:) = cnt / m;
    if dep(head) < maxD && m >= 2*minLeaf && max(cnt) < m
        fs = randperm(d, mtry); best = inf; bf = 0; bt = 0;
        for j = fs
            [vs, o] = sort(X(id,j)); ys = yy(o);
            oh = zeros(m, K); oh(sub2ind([m K], (1:m)', ys)) = 1;
            Cl = cumsum(oh, 1); Cl = Cl(1:m-1,:);
            nl = (1:m-1)'; nr = m - nl;
            Cr = repmat(cnt, m-1, 1) - Cl;
            gl = 1 - sum((Cl./repmat(nl,1,K)).^2, 2);
            gr = 1 - sum((Cr./repmat(nr,1,K)).^2, 2);
            imp = (nl.*gl + nr.*gr)/m;
            valid = vs(1:m-1) < vs(2:m) & nl >= minLeaf & nr >= minLeaf;
            imp(~valid) = inf;
            [mi, k] = min(imp);
            if mi < best, best = mi; bf = j; bt = (vs(k) + vs(k+1))/2; end
        end
        pImp = 1 - sum((cnt/m).^2);
        if bf > 0 && isfinite(best) && best < pImp - 1e-9
            feat(head) = bf; thr(head) = bt;
            gain(bf) = gain(bf) + (pImp - best)*m;
            gl = X(id,bf) <= bt;
            nn = nn + 1; idxs{nn} = id(gl);  dep(nn) = dep(head) + 1; Lc(head) = nn;
            nn = nn + 1; idxs{nn} = id(~gl); dep(nn) = dep(head) + 1; Rc(head) = nn;
        end
    end
    idxs{head} = [];
    head = head + 1;
end
T.feat = feat(1:nn); T.thr = thr(1:nn); T.L = Lc(1:nn); T.R = Rc(1:nn); T.prob = prob(1:nn,:); T.nn = nn;
end
function P = vmRFProb(RF, X)
n = size(X,1); P = zeros(n, RF.K);
for t = 1:numel(RF.trees)
    T = RF.trees{t}; node = ones(n,1);
    for nd = 1:T.nn
        if T.feat(nd) > 0
            ids = find(node == nd);
            if ~isempty(ids)
                go = X(ids, T.feat(nd)) <= T.thr(nd);
                node(ids(go)) = T.L(nd); node(ids(~go)) = T.R(nd);
            end
        end
    end
    P = P + T.prob(node,:);
end
P = P / numel(RF.trees);
end

% ---------- metrics ----------
function mt = vmMetrics(yt, yp, K)
CM = accumarray([yt(:) yp(:)], 1, [K K]);
tp = diag(CM)'; cs = sum(CM,1); rs = sum(CM,2)';
P = tp ./ max(cs,1); R = tp ./ max(rs,1); F = 2*P.*R ./ max(P+R, eps);
pres = rs > 0;
mt.CM = CM; mt.P = P(:); mt.R = R(:); mt.F = F(:);
mt.acc = sum(tp)/max(sum(CM(:)),1);
mt.mP = mean(P(pres)); mt.mR = mean(R(pres)); mt.mF = mean(F(pres));
end
function [rc, auc] = vmROC(s, pos)
[~, o] = sort(s, 'descend'); pos = pos(o);
np = max(sum(pos),1); nn = max(sum(~pos),1);
tpr = [0; cumsum(pos)/np]; fpr = [0; cumsum(~pos)/nn];
auc = trapz(fpr, tpr);
id = unique(round(linspace(1, numel(tpr), 200)));
rc = [fpr(id) tpr(id)];
end

% =========================================================================
%            STAGE 5 : ANALYSIS  (DIGITAL TWIN ATTACK SIMULATION)
% =========================================================================
function S = vmS5_Analysis(S)
C = S.C; vmSeed(21);
T = 120; t0 = 30; nS = 6; tt = (1:T)';
A.T = T; A.t0 = t0;
A.det = zeros(1,nS); A.con = zeros(1,nS); A.rec = zeros(1,nS);
A.res = zeros(1,nS); A.eff = zeros(1,nS); A.loss = zeros(1,nS);
A.correct = false(1,nS); A.detected = false(1,nS); A.fa = zeros(1,nS);
A.avail = zeros(T,nS); A.conf = zeros(T,nS); A.pAtk = zeros(T,nS);
for s = 1:nS
    cls = s + 1;
    a = zeros(T,1); on = tt >= t0;
    a(on) = C.amax(s) * min(1, (tt(on) - t0 + 1)/C.ramp(s));
    Xraw = vmTwinSample(S, cls, a);
    Pe = vmPredictRaw(S, Xraw);
    [~, p] = max(Pe, [], 2);
    A.conf(:,s) = Pe(:,cls); A.pAtk(:,s) = 1 - Pe(:,1);
    flag = p ~= 1;
    A.fa(s) = sum(flag(1:t0-1));
    dt = NaN;
    for t = t0+1:T
        if flag(t) && flag(t-1), dt = t - t0 + 1; break; end
    end
    if isnan(dt), dt = T - t0; else, A.detected(s) = true; end
    after = p(t0:end); after = after(after > 1);
    if ~isempty(after), A.correct(s) = mode(after) == cls; end
    con = dt + C.resp(s)*(0.8 + 0.4*rand);
    rec = con + C.restore(s)*(0.8 + 0.4*rand);
    if ~A.correct(s), con = con*1.3; rec = rec*1.3; end
    tau = 0.8*C.ramp(s) + 1;
    av = 100*ones(T,1);
    Ac = 100 - (100 - C.minAvail(s))*(1 - exp(-con/tau));
    for t = t0:T
        el = t - t0;
        if el <= con
            av(t) = 100 - (100 - C.minAvail(s))*(1 - exp(-el/tau));
        elseif el <= rec
            av(t) = Ac + (100 - Ac)*(el - con)/(rec - con);
        end
    end
    A.avail(:,s) = av;
    A.det(s) = dt; A.con(s) = con; A.rec(s) = rec;
    A.res(s) = mean(av(t0:end));
    A.loss(s) = sum((100 - av)/100) * C.lossRate(s);
    A.eff(s) = 100*(0.35*exp(-dt/10) + 0.25*exp(-con/30) + 0.20*exp(-rec/60) + 0.20*A.correct(s));
end
cc = S.D.classCount(2:7); lk = cc / max(sum(cc),1);
A.likelihood = 0.2 + 0.8*lk/max(lk);
A.impactN = A.loss / max(A.loss);
A.compRisk = zeros(1,6);
for c = 1:6
    A.compRisk(c) = sum(C.IM(:,c)' .* A.likelihood .* (1 - A.eff/100) .* (0.5 + 0.5*A.impactN));
end
A.compRisk = 100 * A.compRisk / max(sum(C.IM,1));
S.A = A;
end

% =========================================================================
%                     STAGE 6 : PREDICTION (LIVE TWIN STREAM)
% =========================================================================
function S = vmS6_Predict(S)
C = S.C; vmSeed(33);
L = 288; dtm = 5;                         % 24 h of 5-minute windows
a = zeros(L,1); cls = ones(L,1);
starts = round(linspace(15, L-20, 9)) + randi([-5 5], 1, 9);
for e = 1:9
    c = randi([2 7]); du = randi([4 12]);
    idx = starts(e):min(L, starts(e)+du-1);
    a(idx) = C.amax(c-1) * min(1, (1:numel(idx))'/2);
    cls(idx) = c;
end
X = zeros(L,20);
for c = 1:C.K
    r = cls == c;
    if any(r)
        if c == 1, X(r,:) = vmTwinSample(S, 1, zeros(sum(r),1));
        else, X(r,:) = vmTwinSample(S, c, a(r)); end
    end
end
truth = cls; truth(a < 0.3) = 1;
Pe = vmPredictRaw(S, X);
[~, p] = max(Pe, [], 2);
PD.L = L; PD.dtm = dtm; PD.truth = truth; PD.pred = p; PD.P = Pe;
PD.pAtk = 1 - Pe(:,1);
mt = vmMetrics(truth, p, C.K);
PD.acc = 100*mt.acc; PD.CM = mt.CM; PD.mF = 100*mt.mF;
atk = truth > 1;
PD.detRate = 100*mean(p(atk) > 1);
PD.faRate = 100*mean(p(~atk) > 1);
risk = 100*PD.pAtk;
PD.risk = vmMovAvg(risk, 3);
[PD.fc, PD.band] = vmHolt(PD.risk, 72);
PD.hourAlerts = sum(reshape(p > 1, 12, 24), 1);
PD.hourTruth = sum(reshape(atk, 12, 24), 1);
PD.predCount = accumarray(p, 1, [C.K 1])';
S.PD = PD;
end

function y = vmMovAvg(x, w)
y = x;
for i = 1:numel(x), y(i) = mean(x(max(1,i-w+1):i)); end
end

function [fc, band] = vmHolt(r, h)
% Holt linear exponential smoothing with damped trend
al = 0.3; be = 0.1; phi = 0.9; l = r(1); b = 0; res = zeros(numel(r),1);
for t = 2:numel(r)
    f = l + phi*b; res(t) = r(t) - f;
    lp = l; l = al*r(t) + (1-al)*(l + phi*b); b = be*(l - lp) + (1-be)*phi*b;
end
k = (1:h)'; base = mean(r);
damp = cumsum(phi.^k);
fc = l + damp*b;
fc = fc + (base - fc).*(1 - exp(-k/24));      % revert towards long-run mean risk
fc = min(100, max(0, fc));
band = min(40, 1.96*std(res)*sqrt(k)/sqrt(numel(k))*2);
end

% =========================================================================
%                     STAGE 7 : OUTPUT & RECOMMENDATIONS
% =========================================================================
function S = vmS7_Output(S)
C = S.C; A = S.A; CL = S.CL; PD = S.PD;
O = struct();
sc = 100 - A.eff;                                  % scenario weakness
[~, o] = sort(sc .* A.likelihood, 'descend');
rec = {};
sev = zeros(0,1);
for s = o
    [~, tgt] = max(C.IM(s,:));
    score = sc(s) * A.likelihood(s);
    sv = vmSeverity(score);
    finding = sprintf('Detected in %.1f min, contained %.1f min, recovered %.1f min; resilience %.1f%%%s', ...
        A.det(s), A.con(s), A.rec(s), A.res(s), vmIf(~A.correct(s), ' (type mis-classified)', ''));
    rec(end+1,:) = {C.SCN{s}, C.COMP{tgt}, finding, sv, C.MIT{s}, sprintf('%.0f', 100*C.reduce(s))}; %#ok<AGROW>
    sev(end+1,1) = find(strcmp({'Critical','High','Medium','Low'}, sv)); %#ok<AGROW>
end
F1 = CL.PRF(:,3);
for k = 2:C.K
    if F1(k) < 0.92
        rec(end+1,:) = {C.CLS{k}, 'Detection model', sprintf('Class F1-score only %.1f%%', 100*F1(k)), ...
            'Medium', ['Augment twin telemetry and retrain detector for ' C.CLS{k}], '15'}; %#ok<AGROW>
        sev(end+1,1) = 3; %#ok<AGROW>
    end
end
if PD.faRate > 5
    rec(end+1,:) = {'False alarms', 'SOC / SIEM', sprintf('False alarm rate %.1f%% on live twin stream', PD.faRate), ...
        'Medium', 'Tune alert thresholds, add alert correlation and analyst feedback loop', '20'};
    sev(end+1,1) = 3;
end
O.rec = rec;
O.sevCount = accumarray(sev, 1, [4 1])';
O.riskBefore = A.compRisk;
red = zeros(1,6);
for c = 1:6, red(c) = sum(C.IM(:,c)'.*C.reduce)/sum(C.IM(:,c)); end
O.riskAfter = A.compRisk .* (1 - red);
O.lossBefore = A.loss; O.lossAfter = A.loss .* (1 - C.reduce);
acc = CL.res(6,1);
O.posture = 0.30*acc + 0.25*mean(A.res) + 0.25*mean(A.eff) + 0.20*(100 - mean(A.compRisk));
O.postureAfter = min(100, 0.30*acc + 0.25*min(100, mean(A.res) + 0.5*(100-mean(A.res))*mean(C.reduce)) + ...
    0.25*min(100, mean(A.eff) + (100-mean(A.eff))*0.5*mean(C.reduce)) + 0.20*(100 - mean(O.riskAfter)));
O.kpi = [acc, CL.res(6,4), PD.detRate, mean(A.res), mean(A.eff), O.posture];
O.kpiNames = {'Ensemble Accuracy','Macro F1-score','Live Detection Rate','Avg Cyber Resilience','Avg Security Effectiveness','Security Posture'};
if O.posture >= 80, lvl = 'STRONG'; elseif O.posture >= 65, lvl = 'MODERATE'; else, lvl = 'WEAK'; end
[~, w] = min(A.eff);
O.level = lvl;
O.verdict = sprintf(['[%s] Security posture %.1f/100 (%s). Weakest scenario: %s. ' ...
    'Projected posture after mitigation: %.1f/100. %d Critical/High findings.'], ...
    S.D.name, O.posture, lvl, C.SCN{w}, O.postureAfter, sum(O.sevCount(1:2)));
S.out = O;
end

function s = vmSeverity(score)
if score >= 30, s = 'Critical'; elseif score >= 18, s = 'High'; elseif score >= 8, s = 'Medium'; else, s = 'Low'; end
end
function o = vmIf(c, a, b)
if c, o = a; else, o = b; end
end

% =========================================================================
%                     TABLES / SUMMARIES / TILES
% =========================================================================
function [cn, dt] = vmTabTable(k, S)
C = S.C;
switch k
    case 1
        cn = {'Class','Records','Share %','Category'};
        cc = S.D.classCount; dt = cell(C.K+1, 4);
        for c = 1:C.K
            dt(c,:) = {C.CLS{c}, num2str(cc(c)), sprintf('%.2f', 100*cc(c)/sum(cc)), vmIf(c==1,'Normal','Attack')};
        end
        dt(C.K+1,:) = {'TOTAL', num2str(sum(cc)), '100.00', sprintf('%d attack records', sum(cc(2:end)))};
    case 2
        R = S.PR;
        cn = {'Pre-processing step','Value','Detail'};
        dt = {'Raw records', num2str(R.N0), 'All datasets merged';
              'Duplicates removed', num2str(R.nDup), 'Exact duplicate rows';
              'Clean records', num2str(R.N1), 'After de-duplication';
              'Missing cells imputed', num2str(sum(R.missInj)), 'Per-dataset median';
              'Structural gaps harmonised', num2str(sum(R.missStruct)), 'Twin baseline median';
              'Outlier cells capped', num2str(sum(R.nOut)), 'P1-P99 winsorisation';
              'Transform', 'log1p + z-score', 'Skewed traffic features';
              'Engineered features', '4', strjoin(C.FE, ', ');
              'Train / Val / Test', sprintf('%d / %d / %d', numel(R.idTr), numel(R.idVa), numel(R.idTe)), 'Stratified 60/10/30'};
    case 3
        FX = S.FX; cn = {'Rank','Feature','Fisher score','Selected'};
        dt = cell(numel(FX.rank), 4);
        for i = 1:numel(FX.rank)
            j = FX.rank(i);
            dt(i,:) = {num2str(i), C.FALL{j}, sprintf('%.3f', FX.fisher(j)), vmIf(any(FX.sel==j),'Yes','No')};
        end
    case 4
        CL = S.CL; cn = {'Model','Accuracy %','Precision %','Recall %','F1 %','Time (s)'};
        dt = cell(6,6);
        for m = 1:6
            dt(m,:) = {CL.names{m}, sprintf('%.2f',CL.res(m,1)), sprintf('%.2f',CL.res(m,2)), ...
                sprintf('%.2f',CL.res(m,3)), sprintf('%.2f',CL.res(m,4)), sprintf('%.2f',CL.time(m))};
        end
    case 5
        A = S.A; cn = {'Scenario','Detect (min)','Contain (min)','Recover (min)','Resilience %','Effectiveness %','Type correct','Est. loss (USD)'};
        dt = cell(6,8);
        for s = 1:6
            dt(s,:) = {C.SCN{s}, sprintf('%.1f',A.det(s)), sprintf('%.1f',A.con(s)), sprintf('%.1f',A.rec(s)), ...
                sprintf('%.1f',A.res(s)), sprintf('%.1f',A.eff(s)), vmIf(A.correct(s),'Yes','No'), sprintf('%.0f',A.loss(s))};
        end
    case 6
        PD = S.PD; cn = {'Live twin stream metric','Value'};
        dt = {'Monitoring horizon','24 h (288 x 5-min windows)';
              'Window classification accuracy', sprintf('%.2f %%', PD.acc);
              'Macro F1-score', sprintf('%.2f %%', PD.mF);
              'Attack-window detection rate', sprintf('%.2f %%', PD.detRate);
              'False alarm rate', sprintf('%.2f %%', PD.faRate);
              'Peak risk index', sprintf('%.1f', max(PD.risk));
              'Mean forecast risk (next 6 h)', sprintf('%.1f', mean(PD.fc));
              'Total alerts raised', num2str(sum(PD.hourAlerts))};
    case 7
        cn = {'Scenario','Target component','Finding','Severity','Mitigation','Risk reduction %'};
        dt = S.out.rec;
end
end

function L = vmTabSummary(k, S)
C = S.C;
switch k
    case 1
        D = S.D;
        L = {'DATA COLLECTION', ['Selected dataset : ' D.name], ['Reference schema : ' D.ref], ...
             ['File : ' D.file], sprintf('Total records : %d', numel(D.y)), ...
             sprintf('Features available : %d of 20', D.nFeat), sprintf('Raw missing cells : %d', D.missTotal), ...
             sprintf('Normal records : %d', D.classCount(1)), sprintf('Attack records : %d', sum(D.classCount(2:end))), ...
             'Attack types found:'};
        for c = 2:C.K, L{end+1} = sprintf('  %-20s : %d', C.CLS{c}, D.classCount(c)); end %#ok<AGROW>
    case 2
        R = S.PR;
        L = {'DATA PRE-PROCESSING', sprintf('Duplicates removed : %d', R.nDup), ...
             sprintf('Missing cells imputed : %d', sum(R.missInj)), sprintf('Structural gaps filled : %d', sum(R.missStruct)), ...
             sprintf('Outlier cells capped : %d', sum(R.nOut)), 'Transform: log1p for skewed features, z-score scaling', ...
             sprintf('Final feature space : %d (20 + 4 engineered)', size(R.Z,2)), ...
             sprintf('Train %d | Validation %d | Test %d', numel(R.idTr), numel(R.idVa), numel(R.idTe))};
    case 3
        FX = S.FX;
        L = {'FEATURE EXTRACTION', 'Method: Fisher discriminant score ranking + PCA', ...
             sprintf('Selected features : %d of %d', FX.nSel, numel(FX.fisher)), ...
             sprintf('PC1 + PC2 variance : %.1f %%', sum(FX.expl(1:2))), 'Top 5 features:'};
        for i = 1:5, L{end+1} = sprintf('  %d. %s (%.3f)', i, C.FALL{FX.rank(i)}, FX.fisher(FX.rank(i))); end %#ok<AGROW>
    case 4
        CL = S.CL;
        L = {'CLASSIFICATION (7 classes)', sprintf('Best single model : %s (%.2f %%)', CL.names{CL.best}, CL.res(CL.best,1)), ...
             sprintf('VaultMirror Ensemble accuracy : %.2f %%', CL.res(6,1)), sprintf('Ensemble macro F1 : %.2f %%', CL.res(6,4)), ...
             sprintf('Mean one-vs-rest AUC : %.4f', mean(CL.auc)), 'Ensemble weights (validation based):'};
        for m = 1:5, L{end+1} = sprintf('  %-22s %.3f', CL.names{m}, S.M.w(m)); end %#ok<AGROW>
    case 5
        A = S.A;
        L = {'DIGITAL TWIN ATTACK SIMULATION', 'Six scenarios injected into the twin at t = 30 min', ...
             sprintf('Mean detection time : %.1f min', mean(A.det)), sprintf('Mean containment time : %.1f min', mean(A.con)), ...
             sprintf('Mean recovery time : %.1f min', mean(A.rec)), sprintf('Mean cyber resilience : %.1f %%', mean(A.res)), ...
             sprintf('Scenarios detected : %d / 6', sum(A.detected)), sprintf('Correct attack type : %d / 6', sum(A.correct))};
        [~, w] = max(A.compRisk); L{end+1} = ['Most vulnerable component : ' C.COMP{w}];
    case 6
        PD = S.PD;
        L = {'PREDICTION (24 h live twin stream)', sprintf('Accuracy : %.2f %%', PD.acc), sprintf('Detection rate : %.2f %%', PD.detRate), ...
             sprintf('False alarm rate : %.2f %%', PD.faRate), sprintf('Current risk index : %.1f', PD.risk(end)), ...
             sprintf('Forecast risk in 6 h : %.1f (+/- %.1f)', PD.fc(end), PD.band(end)), 'Forecast: Holt linear exponential smoothing'};
    case 7
        O = S.out;
        L = {'OUTPUT', sprintf('Security posture score : %.1f / 100 (%s)', O.posture, O.level), ...
             sprintf('Projected after mitigation : %.1f / 100', O.postureAfter), ...
             sprintf('Findings: Critical %d | High %d | Medium %d | Low %d', O.sevCount), ...
             sprintf('Total est. loss before mitigation : USD %.0f', sum(O.lossBefore)), ...
             sprintf('Total est. loss after mitigation : USD %.0f', sum(O.lossAfter)), '', O.verdict};
end
end

function v = vmTiles(S)
C = S.C; CL = S.CL; A = S.A; O = S.out;
v = { S.D.name, sprintf('%d records', numel(S.D.y));
      CL.names{CL.best}, sprintf('%.2f %%', CL.res(CL.best,1));
      sprintf('%.2f %%', CL.res(6,1)), sprintf('F1 %.2f %%', CL.res(6,4));
      sprintf('%.1f min', mean(A.det)), sprintf('contain %.1f min', mean(A.con));
      sprintf('%.1f min', mean(A.rec)), 'mean over 6 attacks';
      sprintf('%.1f %%', mean(A.res)), 'service availability';
      sprintf('%.1f / 100', O.posture), O.level;
      sprintf('%d', sum(O.sevCount(1:2))), sprintf('of %d findings', size(O.rec,1)) };
end

% =========================================================================
%                     PLOT SPECIFICATIONS
% =========================================================================
function sp = vmSpecs(k)
switch k
    case 1
        sp = {{'Records per Class (Normal vs Attacks)',@p1a},{'Class Distribution',@p1b},{'Normal vs Attack Share',@p1c}, ...
              {'Raw Missing Values per Feature',@p1d},{'Raw Feature Ranges',@p1e},{'Class Signature (Key Features)',@p1f}};
    case 2
        sp = {{'Record Flow Through Pipeline',@p2a},{'Missing / Harmonised Cells per Feature',@p2b},{'Outliers Capped per Feature',@p2c}, ...
              {'Distribution Before vs After Transform',@p2d},{'Stratified Train/Val/Test Split',@p2e},{'Feature Scale Before vs After',@p2f}};
    case 3
        sp = {{'Fisher Discriminant Score',@p3a},{'Correlation of Selected Features',@p3b},{'PCA Explained Variance',@p3c}, ...
              {'PCA Projection by Class',@p3d},{'Class Mean Profile (Top 8 Features)',@p3e},{'Feature Group Contribution',@p3f}};
    case 4
        sp = {{'Model Accuracy Comparison',@p4a},{'Ensemble Confusion Matrix',@p4b},{'Per-class Precision/Recall/F1',@p4c}, ...
              {'ROC Curves (One-vs-Rest)',@p4d},{'Training Loss Curves',@p4e},{'Macro Metrics by Model',@p4f}};
    case 5
        sp = {{'Detection / Containment / Recovery Time',@p5a},{'Twin Service Availability',@p5b},{'Detector Confidence During Attack',@p5c}, ...
              {'Component Vulnerability Index',@p5d},{'Cyber Risk Matrix',@p5e},{'Security Effectiveness Radar',@p5f}};
    case 6
        sp = {{'Live Stream: Truth vs Prediction',@p6a},{'Attack Probability (24 h)',@p6b},{'Risk Index Forecast (next 6 h)',@p6c}, ...
              {'Predicted Class Distribution',@p6d},{'Hourly Alerts vs Actual Attacks',@p6e},{'Live Stream Confusion Matrix',@p6f}};
    case 7
        sp = {{'Security Posture Gauge',@p7a},{'Findings by Severity',@p7b},{'Component Risk Before vs After Mitigation',@p7c}, ...
              {'Key Performance Indicators',@p7d},{'Model Ranking (Macro F1)',@p7e},{'Estimated Financial Impact',@p7f}};
    otherwise
        sp = {{'Model Accuracy Comparison',@p4a},{'Detection / Containment / Recovery Time',@p5a},{'Attack Probability (24 h)',@p6b}, ...
              {'Component Vulnerability Index',@p5d},{'Security Posture Gauge',@p7a},{'Risk Index Forecast (next 6 h)',@p6c}};
end
end

function vmStyle(ax, ttl, xl, yl)
title(ax, ttl, 'FontSize', 9, 'FontWeight', 'bold');
if ~isempty(xl), xlabel(ax, xl); end
if ~isempty(yl), ylabel(ax, yl); end
grid(ax, 'on'); box(ax, 'on');
set(ax, 'FontSize', 7.5);
end
function vmXT(ax, lab, rot)
set(ax, 'XTick', 1:numel(lab), 'XTickLabel', lab);
if nargin > 2, try, set(ax, 'XTickLabelRotation', rot); catch, end, end
xlim(ax, [0.4 numel(lab)+0.6]);
end
function vmBarColor(h, col)
for i = 1:numel(h), set(h(i), 'FaceColor', col(mod(i-1,size(col,1))+1,:)); end
end
function vmHeat(ax, M, xl, yl, fmt, cmap)
imagesc(M, 'Parent', ax); colormap(ax, cmap);
set(ax, 'XTick', 1:size(M,2), 'XTickLabel', xl, 'YTick', 1:size(M,1), 'YTickLabel', yl);
try, set(ax, 'XTickLabelRotation', 45); catch, end
if ~isempty(fmt)
    mx = max(M(:)); mn = min(M(:));
    for i = 1:size(M,1)
        for j = 1:size(M,2)
            if (M(i,j) - mn) > 0.6*(mx - mn), tc = [1 1 1]; else, tc = [0 0 0]; end
            text(j, i, sprintf(fmt, M(i,j)), 'Parent', ax, 'HorizontalAlignment', 'center', 'FontSize', 7, 'Color', tc);
        end
    end
end
axis(ax, 'tight');
end
function cm = vmBlues()
t = linspace(0,1,64)'; cm = [1-0.85*t, 1-0.6*t, 1-0.25*t];
end
function cm = vmRdBu()
t = linspace(-1,1,64)';
cm = [min(1,1+t) , 1-abs(t)*0.85, min(1,1-t)];
cm(:,1) = 0.15 + 0.85*cm(:,1); cm(:,3) = 0.15 + 0.85*cm(:,3);
end
function vmPie(ax, x, lab, col)
% pie with labels only on large slices + legend with every class (no overlap)
x = x(:)'; k = x > 0; x = x(k); lab = lab(k); col = col(k,:);
pc = 100*x/sum(x);
sl = cell(size(lab)); lg = cell(size(lab));
for i = 1:numel(lab)
    if pc(i) >= 6, sl{i} = sprintf('%.1f%%', pc(i)); else, sl{i} = ''; end
    lg{i} = sprintf('%s: %d (%.1f%%)', lab{i}, round(x(i)), pc(i));
end
h = pie(ax, x, sl);
ty = get(h, 'Type'); if ischar(ty), ty = {ty}; end
p = h(strcmp(ty, 'patch')); p = p(:);
if numel(p) == size(col,1)
    for i = 1:numel(p), set(p(i), 'FaceColor', col(i,:)); end
end
t = findobj(h, 'Type', 'text'); set(t, 'FontSize', 7, 'FontWeight', 'bold');
axis(ax, 'equal'); axis(ax, 'off');
if numel(p) == numel(lg)
    legend(ax, p, lg, 'Location', 'eastoutside', 'FontSize', 6.5);
end
end

% ---------------- TAB 1 ----------------
function p1a(ax, S)
cc = S.D.classCount; hold(ax, 'on');
for c = 1:S.C.K
    patch(c + [-0.35 0.35 0.35 -0.35], [0 0 cc(c) cc(c)], S.C.COL(c,:), 'Parent', ax, 'EdgeColor', 'k');
    text(c, cc(c), num2str(cc(c)), 'Parent', ax, 'HorizontalAlignment', 'center', 'VerticalAlignment', 'bottom', 'FontSize', 7.5, 'FontWeight', 'bold');
end
hold(ax, 'off'); ylim(ax, [0 max(cc)*1.15]);
vmXT(ax, S.C.CS, 30); vmStyle(ax, ['Records per Class - ' S.D.name], '', 'Records');
end
function p1b(ax, S)
vmPie(ax, S.D.classCount, S.C.CS, S.C.COL);
title(ax, 'Class Distribution', 'FontSize', 9, 'FontWeight', 'bold');
end
function p1c(ax, S)
cc = S.D.classCount;
vmPie(ax, [cc(1) sum(cc(2:end))], {'Normal','All attacks'}, [0.20 0.63 0.33; 0.80 0.20 0.20]);
title(ax, 'Normal vs Attack Share', 'FontSize', 9, 'FontWeight', 'bold');
end
function p1d(ax, S)
m = S.D.missPerFeat;
h = bar(ax, m, 0.7); set(h, 'FaceColor', [0.85 0.45 0.15]);
fl = arrayfun(@(j) sprintf('F%d', j), 1:20, 'UniformOutput', false);
vmXT(ax, fl, 90); vmStyle(ax, 'Raw Missing Values per Feature', '', 'Missing cells');
end
function p1e(ax, S)
X = S.D.X; pr = find(S.D.P); hold(ax, 'on');
for i = 1:numel(pr)
    v = X(:, pr(i)); v = v(~isnan(v));
    q = log10([vmPrctile(v,5) vmPrctile(v,50) vmPrctile(v,95)] + 1);
    plot(ax, [i i], q([1 3]), '-', 'Color', [0.15 0.40 0.70], 'LineWidth', 4);
    plot(ax, i, q(2), 'o', 'MarkerFaceColor', [0.95 0.55 0.10], 'MarkerEdgeColor', 'k', 'MarkerSize', 5);
end
hold(ax, 'off');
vmXT(ax, arrayfun(@(j) sprintf('F%d', j), pr, 'UniformOutput', false), 90); set(ax, 'FontSize', 7);
title(ax, 'Raw Feature Ranges (P5-P95, dot = median)', 'FontSize', 9, 'FontWeight', 'bold');
ylabel(ax, 'log_{10}(value+1)'); grid(ax, 'on'); box(ax, 'on');
end
function p1f(ax, S)
kf = [1 4 7 5 6 11 12 13 14 17 18 20];
kf = kf(S.D.P(kf));
X = S.D.X; y = S.D.y; M = zeros(S.C.K, numel(kf));
for c = 1:S.C.K
    for j = 1:numel(kf)
        v = X(y == c, kf(j)); v = v(~isnan(v));
        if isempty(v), M(c,j) = 0; else, M(c,j) = log1p(max(vmMedian(v),0)); end
    end
end
mn = min(M,[],1); mx = max(M,[],1);
M = (M - repmat(mn, S.C.K, 1)) ./ repmat(max(mx - mn, eps), S.C.K, 1);
vmHeat(ax, M, S.C.F(kf), S.C.CS, '', vmBlues());
set(ax, 'FontSize', 6.5); try, set(ax, 'TickLabelInterpreter', 'none'); catch, end
title(ax, 'Class Signature (median of key features, scaled)', 'FontSize', 9, 'FontWeight', 'bold');
end
% ---------------- TAB 2 ----------------
function p2a(ax, S)
R = S.PR;
v = [R.N0, R.N1, numel(R.idTr), numel(R.idVa), numel(R.idTe)];
h = bar(ax, v, 0.6); set(h, 'FaceColor', [0.20 0.50 0.65]);
vmXT(ax, {'Raw','Clean','Train','Val','Test'});
for i = 1:numel(v), text(i, v(i), num2str(v(i)), 'Parent', ax, 'HorizontalAlignment','center','VerticalAlignment','bottom','FontSize',7); end
vmStyle(ax, 'Record Flow Through Pipeline', '', 'Records');
ylim(ax, [0 max(v)*1.15]);
end
function p2b(ax, S)
R = S.PR;
h = bar(ax, [R.missInj; R.missStruct]', 'stacked'); vmBarColor(h, [0.90 0.50 0.10; 0.55 0.60 0.70]);
fl = arrayfun(@(j) sprintf('F%d', j), 1:20, 'UniformOutput', false);
vmXT(ax, fl, 90); vmStyle(ax, 'Missing / Harmonised Cells per Feature', '', 'Cells');
legend(ax, {'Missing (median imputed)','Absent (twin harmonised)'}, 'FontSize', 6, 'Location', 'northwest');
end
function p2c(ax, S)
h = bar(ax, S.PR.nOut, 0.7); set(h, 'FaceColor', [0.70 0.25 0.45]);
fl = arrayfun(@(j) sprintf('F%d', j), 1:20, 'UniformOutput', false);
vmXT(ax, fl, 90); vmStyle(ax, 'Outliers Capped per Feature (P1-P99)', '', 'Cells');
end
function p2d(ax, S)
R = S.PR; j = 3;
a = R.Xbefore(:,j); b = R.Z(:,j);
a = (a - min(a))/(max(a) - min(a) + eps); b = (b - min(b))/(max(b) - min(b) + eps);
e = linspace(0,1,41); c = (e(1:end-1) + e(2:end))/2;
ha = vmHist(a, e); hb = vmHist(b, e);
plot(ax, c, ha/sum(ha), '-', 'LineWidth', 1.8, 'Color', [0.85 0.30 0.10]); hold(ax, 'on');
plot(ax, c, hb/sum(hb), '-', 'LineWidth', 1.8, 'Color', [0.10 0.45 0.75]); hold(ax, 'off');
vmStyle(ax, 'bytes\_out: Before vs After Transform', 'Min-max scaled value', 'Density');
legend(ax, {'Before (raw)','After (log1p + z)'}, 'FontSize', 6.5);
end
function h = vmHist(x, e)
x = x(:); h = zeros(1, numel(e)-1);
b = floor((x - e(1)) / (e(end) - e(1)) * (numel(e)-1)) + 1;
b = min(max(b, 1), numel(e)-1);
h(:) = accumarray(b, 1, [numel(e)-1 1]);
end
function p2e(ax, S)
h = bar(ax, S.PR.split, 'stacked'); vmBarColor(h, [0.15 0.45 0.75; 0.95 0.65 0.15; 0.35 0.65 0.35]);
vmXT(ax, S.C.CS, 45); vmStyle(ax, 'Stratified Train/Val/Test Split', '', 'Records');
legend(ax, {'Train 60%','Val 10%','Test 30%'}, 'FontSize', 6.5, 'Location', 'northeast');
end
function p2f(ax, S)
R = S.PR;
h = bar(ax, [log10(R.sdBefore + 1e-6); log10(R.sdAfter + 1e-6)]'); vmBarColor(h, [0.85 0.35 0.15; 0.15 0.55 0.35]);
fl = arrayfun(@(j) sprintf('F%d', j), 1:24, 'UniformOutput', false);
vmXT(ax, fl, 90); vmStyle(ax, 'Feature Scale Before vs After', '', 'log_{10}(std)');
legend(ax, {'Before','After z-score'}, 'FontSize', 6.5, 'Location', 'northeast');
end
% ---------------- TAB 3 ----------------
function p3a(ax, S)
FX = S.FX; f = FX.fisher;
h = bar(ax, f, 0.75); set(h, 'FaceColor', [0.75 0.75 0.78]); hold(ax, 'on');
g = nan(size(f)); g(FX.sel) = f(FX.sel);
h2 = bar(ax, g, 0.75); set(h2, 'FaceColor', [0.10 0.45 0.75]); hold(ax, 'off');
fl = arrayfun(@(j) sprintf('F%d', j), 1:numel(f), 'UniformOutput', false);
vmXT(ax, fl, 90); vmStyle(ax, 'Fisher Discriminant Score (blue = selected)', '', 'Score');
end
function p3b(ax, S)
FX = S.FX; fl = arrayfun(@(j) sprintf('F%d', j), FX.sel, 'UniformOutput', false);
vmHeat(ax, FX.corr, fl, fl, '', vmRdBu()); caxis(ax, [-1 1]);
title(ax, 'Correlation of Selected Features', 'FontSize', 9, 'FontWeight', 'bold'); set(ax, 'FontSize', 6.5);
end
function p3c(ax, S)
e = S.FX.expl(:)'; n = min(10, numel(e));
h = bar(ax, e(1:n), 0.7); set(h, 'FaceColor', [0.30 0.55 0.75]); hold(ax, 'on');
plot(ax, 1:n, cumsum(e(1:n)), '-o', 'Color', [0.85 0.25 0.15], 'LineWidth', 1.5, 'MarkerSize', 4); hold(ax, 'off');
vmXT(ax, arrayfun(@(i) sprintf('PC%d', i), 1:n, 'UniformOutput', false));
ylim(ax, [0 105]); vmStyle(ax, 'PCA Explained Variance', '', 'Variance (%)');
legend(ax, {'Individual','Cumulative'}, 'FontSize', 6.5, 'Location', 'east');
end
function p3d(ax, S)
FX = S.FX; sc = FX.pcaScore; y = FX.pcaY;
id = 1:size(sc,1); if numel(id) > 2000, id = round(linspace(1, numel(id), 2000)); end
hold(ax, 'on');
for c = 1:S.C.K
    k = id(y(id) == c);
    scatter(ax, sc(k,1), sc(k,2), 8, S.C.COL(c,:), 'filled');
end
hold(ax, 'off');
vmStyle(ax, 'PCA Projection by Class', 'PC1', 'PC2');
legend(ax, S.C.CS, 'FontSize', 6, 'Location', 'best');
end
function p3e(ax, S)
FX = S.FX;
vmHeat(ax, FX.classMean, S.C.FALL(FX.top8), S.C.CS, '%.1f', vmRdBu());
m = max(abs(FX.classMean(:))); caxis(ax, [-m m]);
set(ax, 'FontSize', 6.5); try, set(ax, 'TickLabelInterpreter', 'none'); catch, end
title(ax, 'Class Mean z-Profile (Top 8 Features)', 'FontSize', 9, 'FontWeight', 'bold');
end
function p3f(ax, S)
col = [0.15 0.40 0.70; 0.85 0.35 0.15; 0.55 0.30 0.65; 0.10 0.65 0.65; 0.90 0.70 0.10; 0.40 0.65 0.30];
vmPie(ax, S.FX.groupContrib, S.C.GN, col);
title(ax, 'Feature Group Contribution', 'FontSize', 9, 'FontWeight', 'bold');
end
% ---------------- TAB 4 ----------------
function p4a(ax, S)
CL = S.CL; v = CL.res(:,1)';
h = bar(ax, v, 0.65); set(h, 'FaceColor', [0.20 0.45 0.70]); hold(ax, 'on');
g = nan(1,6); g(6) = v(6); h2 = bar(ax, g, 0.65); set(h2, 'FaceColor', [0.10 0.60 0.30]); hold(ax, 'off');
for i = 1:6, text(i, v(i)+0.3, sprintf('%.1f', v(i)), 'Parent', ax, 'HorizontalAlignment', 'center', 'VerticalAlignment', 'bottom', 'FontSize', 7); end
vmXT(ax, {'Softmax','kNN','NaiveBayes','MLP','RF','Ensemble'}, 30);
ylim(ax, [max(0, min(v)-10) 101]); vmStyle(ax, 'Model Accuracy Comparison', '', 'Accuracy (%)');
end
function p4b(ax, S)
CM = S.CL.CM; Cn = 100*CM ./ repmat(max(sum(CM,2),1), 1, size(CM,2));
vmHeat(ax, Cn, S.C.CS, S.C.CS, '%.0f', vmBlues()); caxis(ax, [0 100]);
title(ax, 'Ensemble Confusion Matrix (row %)', 'FontSize', 9, 'FontWeight', 'bold');
xlabel(ax, 'Predicted'); ylabel(ax, 'Actual'); set(ax, 'FontSize', 6.5);
end
function p4c(ax, S)
h = bar(ax, 100*S.CL.PRF); vmBarColor(h, [0.15 0.45 0.75; 0.95 0.55 0.10; 0.20 0.60 0.30]);
vmXT(ax, S.C.CS, 45); ylim(ax, [50 102]);
vmStyle(ax, 'Per-class Precision / Recall / F1', '', '%');
legend(ax, {'Precision','Recall','F1'}, 'FontSize', 6.5, 'Location', 'southwest');
end
function p4d(ax, S)
CL = S.CL; hold(ax, 'on');
for k = 1:S.C.K
    plot(ax, CL.roc{k}(:,1), CL.roc{k}(:,2), '-', 'LineWidth', 1.4, 'Color', S.C.COL(k,:));
end
plot(ax, [0 1], [0 1], 'k--'); hold(ax, 'off');
lg = arrayfun(@(k) sprintf('%s AUC=%.3f', S.C.CS{k}, CL.auc(k)), 1:S.C.K, 'UniformOutput', false);
lg{end+1} = 'Chance';
vmStyle(ax, 'ROC Curves (One-vs-Rest)', 'False positive rate', 'True positive rate');
legend(ax, lg, 'FontSize', 5.5, 'Location', 'southeast'); xlim(ax, [0 1]); ylim(ax, [0 1.02]);
end
function p4e(ax, S)
CL = S.CL;
x1 = linspace(0, 1, numel(CL.lossSM)); x2 = linspace(0, 1, numel(CL.lossMLP));
plot(ax, 100*x1, CL.lossSM, '-', 'LineWidth', 1.6, 'Color', [0.20 0.45 0.75]); hold(ax, 'on');
plot(ax, 100*x2, CL.lossMLP, '-', 'LineWidth', 1.6, 'Color', [0.85 0.30 0.15]); hold(ax, 'off');
vmStyle(ax, 'Training Loss Curves', 'Training progress (%)', 'Cross-entropy loss');
legend(ax, {'Softmax (400 iters)','MLP (80 epochs)'}, 'FontSize', 6.5);
end
function p4f(ax, S)
h = bar(ax, S.CL.res(:,2:4)); vmBarColor(h, [0.15 0.45 0.75; 0.95 0.55 0.10; 0.20 0.60 0.30]);
vmXT(ax, {'Softmax','kNN','NB','MLP','RF','Ensemble'}, 30);
ylim(ax, [max(0, min(min(S.CL.res(:,2:4)))-10) 102]);
vmStyle(ax, 'Macro Precision / Recall / F1 by Model', '', '%');
legend(ax, {'Precision','Recall','F1'}, 'FontSize', 6.5, 'Location', 'southeast');
end
% ---------------- TAB 5 ----------------
function p5a(ax, S)
A = S.A;
h = bar(ax, [A.det; A.con; A.rec]'); vmBarColor(h, [0.95 0.60 0.10; 0.80 0.25 0.20; 0.20 0.50 0.75]);
vmXT(ax, S.C.CS(2:7), 30); vmStyle(ax, 'Detection / Containment / Recovery Time', '', 'Minutes');
legend(ax, {'Detection','Containment','Recovery'}, 'FontSize', 6.5, 'Location', 'northwest');
end
function p5b(ax, S)
A = S.A; hold(ax, 'on');
for s = 1:6, plot(ax, 1:A.T, A.avail(:,s), '-', 'LineWidth', 1.5, 'Color', S.C.COL(s+1,:)); end
plot(ax, [A.t0 A.t0], [0 105], 'k--'); hold(ax, 'off');
ylim(ax, [0 105]); xlim(ax, [1 A.T]);
vmStyle(ax, 'Twin Service Availability (attack at t=30)', 'Time (min)', 'Availability (%)');
legend(ax, S.C.CS(2:7), 'FontSize', 6, 'Location', 'southeast');
end
function p5c(ax, S)
A = S.A; hold(ax, 'on');
for s = 1:6, plot(ax, 1:A.T, vmMovAvg(A.conf(:,s), 3), '-', 'LineWidth', 1.3, 'Color', S.C.COL(s+1,:)); end
plot(ax, [A.t0 A.t0], [0 1], 'k--'); hold(ax, 'off');
ylim(ax, [0 1.02]); xlim(ax, [1 A.T]);
vmStyle(ax, 'Detector Confidence for True Attack Type', 'Time (min)', 'Probability');
legend(ax, S.C.CS(2:7), 'FontSize', 6, 'Location', 'east');
end
function p5d(ax, S)
r = S.A.compRisk; [~, o] = sort(r);
h = barh(ax, r(o), 0.65); set(h, 'FaceColor', [0.80 0.30 0.20]);
set(ax, 'YTick', 1:6, 'YTickLabel', S.C.COMP(o)); ylim(ax, [0.4 6.6]);
vmStyle(ax, 'Component Vulnerability Index', 'Risk index (0-100)', '');
end
function p5e(ax, S)
A = S.A;
patch([0 0.5 0.5 0], [0 0 0.5 0.5], [0.80 0.92 0.80], 'Parent', ax, 'EdgeColor', 'none'); hold(ax, 'on');
patch([0.5 1.05 1.05 0.5], [0.5 0.5 1.05 1.05], [0.98 0.80 0.80], 'Parent', ax, 'EdgeColor', 'none');
patch([0.5 1.05 1.05 0.5], [0 0 0.5 0.5], [0.99 0.93 0.75], 'Parent', ax, 'EdgeColor', 'none');
patch([0 0.5 0.5 0], [0.5 0.5 1.05 1.05], [0.99 0.93 0.75], 'Parent', ax, 'EdgeColor', 'none');
for s = 1:6
    scatter(ax, A.likelihood(s), A.impactN(s), 30 + 4*A.rec(s), S.C.COL(s+1,:), 'filled', 'MarkerEdgeColor', 'k');
    text(A.likelihood(s)+0.03, A.impactN(s), S.C.CS{s+1}, 'Parent', ax, 'FontSize', 7);
end
hold(ax, 'off'); xlim(ax, [0 1.05]); ylim(ax, [0 1.05]);
vmStyle(ax, 'Cyber Risk Matrix (bubble = recovery time)', 'Likelihood', 'Financial impact (norm.)');
end
function p5f(ax, S)
vmRadar(ax, S.A.eff/100, S.C.CS(2:7), [0.10 0.45 0.75]);
title(ax, 'Security Effectiveness Radar (%)', 'FontSize', 9, 'FontWeight', 'bold');
end
function vmRadar(ax, v, lab, col)
n = numel(v); th = pi/2 - 2*pi*(0:n-1)/n; hold(ax, 'on');
for r = 0.25:0.25:1
    plot(ax, r*cos([th th(1)]), r*sin([th th(1)]), '-', 'Color', [0.8 0.8 0.8]);
end
for i = 1:n
    plot(ax, [0 cos(th(i))], [0 sin(th(i))], '-', 'Color', [0.8 0.8 0.8]);
    text(1.18*cos(th(i)), 1.12*sin(th(i)), sprintf('%s\n%.0f', lab{i}, 100*v(i)), 'Parent', ax, ...
        'HorizontalAlignment', 'center', 'FontSize', 7);
end
patch(v(:)'.*cos(th), v(:)'.*sin(th), col, 'Parent', ax, 'FaceAlpha', 0.35, 'EdgeColor', col, 'LineWidth', 1.5);
hold(ax, 'off'); axis(ax, 'equal'); axis(ax, 'off'); xlim(ax, [-1.45 1.45]); ylim(ax, [-1.35 1.35]);
end
% ---------------- TAB 6 ----------------
function p6a(ax, S)
PD = S.PD; t = (1:PD.L)*PD.dtm/60;
stairs(ax, t, PD.truth, '-', 'LineWidth', 2.2, 'Color', [0.75 0.75 0.75]); hold(ax, 'on');
stairs(ax, t, PD.pred, '-', 'LineWidth', 1.0, 'Color', [0.85 0.20 0.20]); hold(ax, 'off');
set(ax, 'YTick', 1:S.C.K, 'YTickLabel', S.C.CS); ylim(ax, [0.5 S.C.K+0.5]); xlim(ax, [0 24]);
vmStyle(ax, 'Live Stream: Ground Truth vs Prediction', 'Hour of day', '');
legend(ax, {'Ground truth','Predicted'}, 'FontSize', 6.5, 'Location', 'northwest');
end
function p6b(ax, S)
PD = S.PD; t = (1:PD.L)*PD.dtm/60;
area(ax, t, PD.pAtk, 'FaceColor', [0.95 0.55 0.45], 'EdgeColor', [0.75 0.15 0.10]); hold(ax, 'on');
plot(ax, [0 24], [0.5 0.5], 'k--', 'LineWidth', 1); hold(ax, 'off');
ylim(ax, [0 1.02]); xlim(ax, [0 24]);
vmStyle(ax, 'Attack Probability over 24 h', 'Hour of day', 'P(attack)');
end
function p6c(ax, S)
PD = S.PD; t = (1:PD.L)*PD.dtm/60; tf = 24 + (1:numel(PD.fc))*PD.dtm/60;
up = min(100, PD.fc + PD.band); lo = max(0, PD.fc - PD.band);
fill([tf fliplr(tf)], [up' fliplr(lo')], [0.80 0.88 0.98], 'Parent', ax, 'EdgeColor', 'none'); hold(ax, 'on');
plot(ax, t, PD.risk, '-', 'Color', [0.15 0.35 0.65], 'LineWidth', 1.1);
plot(ax, tf, PD.fc, '-', 'Color', [0.85 0.25 0.15], 'LineWidth', 2);
hold(ax, 'off'); xlim(ax, [0 30]); ylim(ax, [0 105]);
vmStyle(ax, 'Risk Index: History + 6 h Forecast', 'Hour', 'Risk index');
legend(ax, {'95% band','Observed risk','Forecast'}, 'FontSize', 6.5, 'Location', 'northwest');
end
function p6d(ax, S)
vmPie(ax, S.PD.predCount, S.C.CS, S.C.COL);
title(ax, 'Predicted Class Distribution', 'FontSize', 9, 'FontWeight', 'bold');
end
function p6e(ax, S)
PD = S.PD;
h = bar(ax, 0:23, [PD.hourTruth; PD.hourAlerts]'); vmBarColor(h, [0.60 0.60 0.65; 0.85 0.25 0.20]);
xlim(ax, [-0.6 23.6]);
vmStyle(ax, 'Hourly Alerts vs Actual Attack Windows', 'Hour of day', 'Windows');
legend(ax, {'Actual attack','Alerts raised'}, 'FontSize', 6.5, 'Location', 'northwest');
end
function p6f(ax, S)
CM = S.PD.CM;
vmHeat(ax, CM, S.C.CS, S.C.CS, '%d', vmBlues());
title(ax, 'Live Stream Confusion Matrix (windows)', 'FontSize', 9, 'FontWeight', 'bold');
xlabel(ax, 'Predicted'); ylabel(ax, 'Actual'); set(ax, 'FontSize', 6.5);
end
% ---------------- TAB 7 ----------------
function p7a(ax, S)
v = S.out.posture; hold(ax, 'on');
seg = [0 50 0.85 0.25 0.20; 50 65 0.95 0.55 0.10; 65 80 0.95 0.80 0.20; 80 100 0.20 0.65 0.30];
for i = 1:4
    th = linspace(pi*(1 - seg(i,1)/100), pi*(1 - seg(i,2)/100), 30);
    patch([0.65*cos(th) fliplr(cos(th))], [0.65*sin(th) fliplr(sin(th))], seg(i,3:5), 'Parent', ax, 'EdgeColor', 'w');
end
a = pi*(1 - v/100);
plot(ax, [0 0.9*cos(a)], [0 0.9*sin(a)], 'k-', 'LineWidth', 3);
plot(ax, 0, 0, 'ko', 'MarkerFaceColor', 'k', 'MarkerSize', 6);
text(0, -0.22, sprintf('%.1f / 100', v), 'Parent', ax, 'HorizontalAlignment', 'center', 'FontSize', 12, 'FontWeight', 'bold');
text(0, -0.42, ['Posture: ' S.out.level], 'Parent', ax, 'HorizontalAlignment', 'center', 'FontSize', 8);
text(-1, -0.08, '0', 'Parent', ax, 'FontSize', 7); text(0.95, -0.08, '100', 'Parent', ax, 'FontSize', 7);
hold(ax, 'off'); axis(ax, 'equal'); axis(ax, 'off'); xlim(ax, [-1.1 1.1]); ylim(ax, [-0.55 1.1]);
title(ax, 'Security Posture Gauge', 'FontSize', 9, 'FontWeight', 'bold');
end
function p7b(ax, S)
vmPie(ax, S.out.sevCount, {'Critical','High','Medium','Low'}, [0.80 0.15 0.15; 0.95 0.50 0.10; 0.95 0.80 0.20; 0.30 0.65 0.35]);
title(ax, 'Findings by Severity', 'FontSize', 9, 'FontWeight', 'bold');
end
function p7c(ax, S)
h = bar(ax, [S.out.riskBefore; S.out.riskAfter]'); vmBarColor(h, [0.85 0.30 0.20; 0.20 0.60 0.35]);
vmXT(ax, S.C.COMPS, 30); vmStyle(ax, 'Component Risk Before vs After Mitigation', '', 'Risk index');
legend(ax, {'Current','After mitigation'}, 'FontSize', 6.5, 'Location', 'northeast');
end
function p7d(ax, S)
v = S.out.kpi;
h = barh(ax, v, 0.6); set(h, 'FaceColor', [0.15 0.45 0.70]);
set(ax, 'YTick', 1:numel(v), 'YTickLabel', S.out.kpiNames); xlim(ax, [0 110]); ylim(ax, [0.4 numel(v)+0.6]);
for i = 1:numel(v), text(v(i)+1, i, sprintf('%.1f', v(i)), 'Parent', ax, 'FontSize', 7); end
vmStyle(ax, 'Key Performance Indicators', '%', '');
end
function p7e(ax, S)
f = S.CL.res(:,4); [fs, o] = sort(f);
h = barh(ax, fs, 0.6); set(h, 'FaceColor', [0.45 0.30 0.65]);
set(ax, 'YTick', 1:6, 'YTickLabel', S.CL.names(o)); ylim(ax, [0.4 6.6]);
xlim(ax, [max(0, min(fs)-10) 101]);
vmStyle(ax, 'Model Ranking (Macro F1)', 'F1 (%)', '');
end
function p7f(ax, S)
h = bar(ax, [S.out.lossBefore; S.out.lossAfter]'/1000); vmBarColor(h, [0.80 0.30 0.20; 0.20 0.60 0.35]);
vmXT(ax, S.C.CS(2:7), 30); vmStyle(ax, 'Estimated Financial Impact per Scenario', '', 'USD (thousand)');
legend(ax, {'Current','After mitigation'}, 'FontSize', 6.5, 'Location', 'northwest');
end

% =========================================================================
%                     REPORT (HTML with embedded graphs + CSV)
% =========================================================================
function vmReport(fig, outFile)
S = getappdata(fig,'S');
interactive = isempty(outFile);
if ~all(S.ready)
    vmLog(fig, 'Pipeline not complete - running all stages before report ...');
    vmRunAll(fig);
    S = getappdata(fig,'S');
    if ~all(S.ready), return; end
end
if isempty(outFile)
    def = ['VaultMirror_Report_' S.D.short '_' datestr(now,'yyyymmdd_HHMMSS') '.html'];
    [f, p] = uiputfile({'*.html','HTML Report (*.html)'}, 'Select location to save the VaultMirror report', def);
    if isequal(f,0) || isequal(p,0), vmLog(fig, 'Report cancelled.'); return; end
    outFile = fullfile(p, f);
end
[pth, nm, ext] = fileparts(outFile);
if isempty(ext), outFile = [outFile '.html']; end
if isempty(pth), pth = pwd; end
set(fig,'Pointer','watch'); drawnow;
vmLog(fig, 'Generating report ...');
C = S.C;
h = {};
h{end+1} = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>VaultMirror Report</title><style>';
h{end+1} = 'body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f2f4f8;color:#1d2433}';
h{end+1} = '.hdr{background:#12284f;color:#fff;padding:22px 36px}.hdr h1{margin:0;font-size:26px}.hdr p{margin:6px 0 0;opacity:.85}';
h{end+1} = '.sec{background:#fff;margin:18px 36px;padding:18px 26px;border-radius:8px;box-shadow:0 1px 4px rgba(0,0,0,.08)}';
h{end+1} = 'h2{color:#12284f;border-bottom:2px solid #d8deea;padding-bottom:6px}table{border-collapse:collapse;width:100%;font-size:13px;margin:10px 0}';
h{end+1} = 'th{background:#1f3b70;color:#fff;padding:6px;text-align:left}td{border:1px solid #dde2ec;padding:5px}tr:nth-child(even){background:#f6f8fc}';
h{end+1} = '.grid{display:flex;flex-wrap:wrap;gap:12px}.fig{width:48%;min-width:420px;text-align:center;font-size:12px;color:#555}.fig img{width:100%;border:1px solid #e3e7ef}';
h{end+1} = '.kpi{display:flex;flex-wrap:wrap;gap:10px}.tile{flex:1;min-width:150px;background:#1f3b70;color:#fff;border-radius:6px;padding:10px;text-align:center}';
h{end+1} = '.tile b{font-size:20px;display:block}ul{margin:4px 0}.note{font-size:12px;color:#666}</style></head><body>';
h{end+1} = ['<div class="hdr"><h1>VaultMirror - Digital Twin Cyber Resilience Test Report</h1><p>Generated ' datestr(now) ...
            ' | Dataset: ' vmEsc(S.D.name) ' | Records: ' num2str(numel(S.D.y)) '</p></div>'];
% executive dashboard
v = vmTiles(S); H = getappdata(fig,'H');
h{end+1} = '<div class="sec"><h2>Executive Dashboard</h2><div class="kpi">';
for i = 1:8
    h{end+1} = ['<div class="tile"><b>' vmEsc(v{i,1}) '</b>' vmEsc(v{i,2}) '<br><small>' vmEsc(H.tileLbl{i}) '</small></div>']; %#ok<AGROW>
end
h{end+1} = ['</div><p><b>Verdict:</b> ' vmEsc(S.out.verdict) '</p>'];
h{end+1} = vmFigHTML(S, 8);
h{end+1} = '</div>';
for k = 1:7
    vmLog(fig, ['  report section ' num2str(k) ' / 7']);
    h{end+1} = ['<div class="sec"><h2>' vmEsc(C.TABS{k}) '</h2><ul>']; %#ok<AGROW>
    L = vmTabSummary(k, S);
    for i = 1:numel(L)
        if ~isempty(strtrim(L{i})), h{end+1} = ['<li>' vmEsc(L{i}) '</li>']; end %#ok<AGROW>
    end
    h{end+1} = '</ul>'; %#ok<AGROW>
    [cn, dt] = vmTabTable(k, S);
    h{end+1} = vmTableHTML(cn, dt); %#ok<AGROW>
    h{end+1} = vmFigHTML(S, k); %#ok<AGROW>
    h{end+1} = '</div>'; %#ok<AGROW>
end
h{end+1} = ['<div class="sec note"> DATASETS ARE SYNTHETIC EXAMPLES GENERATED BY VAULTMIRROR; ' ...
            'THEIR NAMES REFERENCE PUBLIC DATASET SCHEMAS, NOT COPIES OF THOSE DATASETS. ' ...
            '(Softmax Regression, k-NN, Gaussian Naive Bayes, MLP, Random Forest and a validation-weighted ensemble).</div></body></html>'];
fid = fopen(outFile, 'w');
if fid < 0
    set(fig,'Pointer','arrow'); errordlg(['Cannot write file: ' outFile], 'VaultMirror'); return;
end
fprintf(fid, '%s\n', h{:});
fclose(fid);
% CSV results next to the report
[pth, nm] = fileparts(outFile);
vmCellCSV(fullfile(pth, [nm '_Recommendations.csv']), {'Scenario','Target','Finding','Severity','Mitigation','RiskReductionPct'}, S.out.rec);
PD = S.PD; pc = cell(PD.L, 5);
for i = 1:PD.L
    pc(i,:) = {sprintf('%.2f', i*PD.dtm/60), C.CLS{PD.truth(i)}, C.CLS{PD.pred(i)}, sprintf('%.4f', PD.pAtk(i)), sprintf('%.2f', PD.risk(i))};
end
vmCellCSV(fullfile(pth, [nm '_LivePredictions.csv']), {'Hour','GroundTruth','Predicted','AttackProbability','RiskIndex'}, pc);
[cn, dt] = vmTabTable(4, S); vmCellCSV(fullfile(pth, [nm '_ModelResults.csv']), cn, dt);
[cn, dt] = vmTabTable(5, S); vmCellCSV(fullfile(pth, [nm '_TwinSimulation.csv']), cn, dt);
set(fig,'Pointer','arrow');
vmLog(fig, ['Report saved: ' outFile]);
if interactive
    try
        a = questdlg(sprintf('Report saved to:\n%s\n\n(+ 4 CSV result files)\n\nOpen it now?', outFile), 'VaultMirror', 'Open', 'Close', 'Open');
        if strcmp(a, 'Open'), try, web(outFile, '-browser'); catch, end, end
    catch
    end
end
end

function s = vmFigHTML(S, k)
sp = vmSpecs(k);
s = '<div class="grid">';
tmp = [tempname '.png'];
for i = 1:numel(sp)
    f = figure('Visible','off','Color','w','Units','pixels','Position',[50 50 760 470]);
    ax = axes('Parent', f);
    try
        feval(sp{i}{2}, ax, S);
        set(findall(f,'Type','axes'),'FontSize',9);
        print(f, tmp, '-dpng', '-r110');
        fid = fopen(tmp, 'r'); b = fread(fid, inf, '*uint8')'; fclose(fid);
        s = [s '<div class="fig"><img src="data:image/png;base64,' vmB64(b) '"><br>Fig ' num2str(k) '.' num2str(i) ' - ' vmEsc(sp{i}{1}) '</div>']; %#ok<AGROW>
    catch err
        s = [s '<div class="fig">Figure could not be rendered: ' vmEsc(err.message) '</div>']; %#ok<AGROW>
    end
    close(f);
end
if exist(tmp, 'file'), delete(tmp); end
s = [s '</div>'];
end

function s = vmTableHTML(cn, dt)
s = ['<table><tr><th>' strjoin(cellfun(@vmEsc, cn, 'UniformOutput', false), '</th><th>') '</th></tr>'];
for i = 1:size(dt,1)
    r = cellfun(@(x) vmEsc(vmStr(x)), dt(i,:), 'UniformOutput', false);
    s = [s '<tr><td>' strjoin(r, '</td><td>') '</td></tr>']; %#ok<AGROW>
end
s = [s '</table>'];
end

function s = vmStr(x)
if ischar(x), s = x; else, s = num2str(x); end
end

function s = vmEsc(s)
s = vmStr(s);
s = strrep(s, '&', '&amp;'); s = strrep(s, '<', '&lt;'); s = strrep(s, '>', '&gt;');
end

function vmCellCSV(fname, hdr, dt)
fid = fopen(fname, 'w');
if fid < 0, return; end
fprintf(fid, '%s\n', strjoin(hdr, ','));
for i = 1:size(dt,1)
    r = cellfun(@(x) ['"' strrep(vmStr(x), '"', '''') '"'], dt(i,:), 'UniformOutput', false);
    fprintf(fid, '%s\n', strjoin(r, ','));
end
fclose(fid);
end

function out = vmB64(b)
tbl = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
n = numel(b); pad = mod(3 - mod(n,3), 3);
b = [double(b(:)'), zeros(1, pad)];
b = reshape(b, 3, []);
v = b(1,:)*65536 + b(2,:)*256 + b(3,:);
idx = [floor(v/262144); mod(floor(v/4096),64); mod(floor(v/64),64); mod(v,64)] + 1;
out = tbl(idx(:)');
if pad > 0, out(end-pad+1:end) = '='; end
end

% =========================================================================
%                     SMALL UTILITIES
% =========================================================================
function vmSeed(s)
try
    rng(s, 'twister');
catch
    rand('seed', s); randn('seed', s); %#ok<RAND>
end
end
function m = vmMedian(v)
v = sort(v(~isnan(v)));
if isempty(v), m = 0; return; end
n = numel(v);
if mod(n,2), m = v((n+1)/2); else, m = (v(n/2) + v(n/2+1))/2; end
end
function q = vmPrctile(v, p)
v = sort(v(~isnan(v)));
if isempty(v), q = 0; return; end
n = numel(v); r = 1 + (n-1)*p/100; lo = floor(r); hi = ceil(r);
q = v(lo) + (r - lo)*(v(hi) - v(lo));
end
