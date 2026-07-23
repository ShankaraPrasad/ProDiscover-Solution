#include <stdio.h>
#include <string.h>

#define MAX_RULES 50
#define NAME_LENGTH 30
#define PATTERN_LENGTH 80
#define BUFFER_SIZE 1024


typedef struct
{
    char malwareName[NAME_LENGTH];
    char pattern[PATTERN_LENGTH];

} Rule;


Rule rules[MAX_RULES];

int ruleCount = 0;
int scannedFiles = 0;
int detectedFiles = 0;

FILE *report;



void loadRules()
{
    FILE *file;

    file = fopen("rules.txt", "r");


    if(file == NULL)
    {
        printf("rules.txt not found\n");
        return;
    }


    while(ruleCount < MAX_RULES)
    {
        if(fscanf(file, "%[^|]|%[^\n]\n",
                  rules[ruleCount].malwareName,
                  rules[ruleCount].pattern) == 2)
        {
            ruleCount++;
        }
        else
        {
            break;
        }
    }


    fclose(file);
}



void writeReport(char filename[], Rule rule)
{
    fprintf(report, "Malware detected\n");
    fprintf(report, "File : %s\n", filename);
    fprintf(report, "Type : %s\n", rule.malwareName);
    fprintf(report, "Pattern : %s\n\n", rule.pattern);
}



void scanFile(char filename[])
{
    FILE *file;
    char buffer[BUFFER_SIZE + 1];

    int bytesRead;
    int found;
    int i;


    file = fopen(filename, "rb");


    if(file == NULL)
    {
        printf("Cannot open file\n");
        return;
    }


    scannedFiles++;

    printf("Scanning : %s\n", filename);


    found = 0;


    while((bytesRead = fread(buffer, 1, BUFFER_SIZE, file)) > 0)
    {

        buffer[bytesRead] = '\0';


        for(i = 0; i < ruleCount; i++)
        {
            if(strstr(buffer, rules[i].pattern) != NULL)
            {
                printf("Threat detected\n");
                printf("File : %s\n", filename);
                printf("Type : %s\n\n",
                       rules[i].malwareName);


                writeReport(filename, rules[i]);


                detectedFiles++;

                found = 1;

                break;
            }
        }


        if(found)
            break;
    }


    fclose(file);
}



int main()
{
    char filename[200];


    report = fopen("scan_report.txt", "w");


    if(report == NULL)
    {
        printf("Unable to create report file\n");
        return 1;
    }



    loadRules();



    if(ruleCount == 0)
    {
        printf("No rules loaded\n");

        fclose(report);

        return 1;
    }



    printf("Rule Based Malware Scanner\n");

    printf("Rules loaded : %d\n\n", ruleCount);



    printf("Enter file name to scan : ");

    scanf("%199s", filename);



    scanFile(filename);



    printf("\nScan completed\n");

    printf("Files scanned : %d\n", scannedFiles);

    printf("Threats found : %d\n", detectedFiles);



    if(detectedFiles == 0)
    {
        printf("Result : Safe\n");
    }
    else
    {
        printf("Result : Malware detected\n");
    }



    printf("Report saved as scan_report.txt\n");


    fclose(report);


    return 0;
}

