/* CS 457: DES Encryptor
   Brent Barbachem & Andrew Hutchson
   We certify this work complies with the JMU Honor Code. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <ctype.h>
#include <limits.h>



/* final_perm: Performs the inverse of the initial permutation, applied after the 16th round of
 the encryption.
 Arguments:
	perm-pointer to the array to permute
 */
void final_perm (char *perm)
{
    char *result = malloc(65 * sizeof(char));
    int i = 0; // loop counter
    int j = 15;
    int k = 31;
    int h = 47;
    int l = 63;
    
    while (i < 64)
    {
        result[i] = perm[h-8];
        result[i+1] = perm[j-8];
        result[i+2] = perm[h];
        result[i+3] = perm[j];
        result[i+4] = perm[l-8];
        result[i+5] = perm[k-8];
        result[i+6] = perm[l];
        result[i+7] = perm[k];
        
        i+= 8;
        j-=1;
        k-=1;
        h-=1;
        l-=1;
    }

    result[64] = '\0';
    
    for (i = 0; i <= 65; i++)
        perm[i] = result[i];
    free(result);
}



/* cipher- determines the row and column for 
 the s-boxes
Arguments:
	arr-pointer to the array containing the bit-wise data
	text-pointer to the array which stores the Hex results
 */
void cipher (char *arr, char *text)
{
    int j = 0;
    int i;
    for (i = 0; i < 16; i++)
    {
        if (arr[j] == '0' && arr[j+1] == '0' && arr[j+2] == '0' && arr[j+3] == '0')
            text[i] = '0';
        else if (arr[j] =='0' && arr[j+1] == '0' && arr[j+2] == '0' && arr[j+3] == '1')
            text[i] = '1';
        else if (arr[j] =='0' && arr[j+1] == '0' && arr[j+2] == '1' && arr[j+3] == '0')
            text[i] = '2';
        else if (arr[j] =='0' && arr[j+1] == '0' && arr[j+2] == '1' && arr[j+3] == '1')
            text[i] = '3';
        else if (arr[j] =='0' && arr[j+1] == '1' && arr[j+2] == '0' && arr[j+3] == '0')
            text[i] = '4';
        else if (arr[j] =='0' && arr[j+1] == '1' && arr[j+2] == '0' && arr[j+3] == '1')
            text[i] = '5';
        else if (arr[j] =='0' && arr[j+1] == '1' && arr[j+2] == '1' && arr[j+3] == '0')
            text[i] = '6';
        else if (arr[j] =='0' && arr[j+1] == '1' && arr[j+2] == '1' && arr[j+3] == '1')
            text[i] = '7';
        else if (arr[j] =='1' && arr[j+1] == '0' && arr[j+2] == '0' && arr[j+3] == '0')
            text[i] = '8';
        else if (arr[j] =='1' && arr[j+1] == '0' && arr[j+2] == '0' && arr[j+3] == '1')
            text[i] = '9';
        else if (arr[j] =='1' && arr[j+1] == '0' && arr[j+2] == '1' && arr[j+3] == '0')
            text[i] = 'A';
        else if (arr[j] =='1' && arr[j+1] == '0' && arr[j+2] == '1' && arr[j+3] == '1')
            text[i] = 'B';
        else if (arr[j] =='1' && arr[j+1] == '1' && arr[j+2] == '0' && arr[j+3] == '0')
            text[i] = 'C';
        else if (arr[j] =='1' && arr[j+1] == '1' && arr[j+2] == '0' && arr[j+3] == '1')
            text[i] = 'D';
        else if (arr[j] =='1' && arr[j+1] == '1' && arr[j+2] == '1' && arr[j+3] == '0')
            text[i] = 'E';
        else
            text[i] = 'F';
        j+=4;

    }
    text[16] = '\0';
}

/* sBits: turn the numbers from the S-boxes into bits again
Arguments:
	temp-pointer to the bitwise array
	k-index value of the bitwise array
	num-number of the S-box used
 */
void sBits (char *temp, int k, int num)
{
    if (num == 0)
    {
        temp[k] = '0';
        temp[k+1] = '0';
        temp[k+2] = '0';
        temp[k+3] = '0';
    }
    else if (num == 1)
    {
        temp[k] = '0';
        temp[k+1] = '0';
        temp[k+2] = '0';
        temp[k+3] = '1';
    }
    else if (num == 2)
    {
        temp[k] = '0';
        temp[k+1] = '0';
        temp[k+2] = '1';
        temp[k+3] = '0';
    }
    else if (num == 3)
    {
        temp[k] = '0';
        temp[k+1] = '0';
        temp[k+2] = '1';
        temp[k+3] = '1';
    }
    else if (num == 4)
    {
        temp[k] = '0';
        temp[k+1] = '1';
        temp[k+2] = '0';
        temp[k+3] = '0';
    }
    else if (num == 5)
    {
        temp[k] = '0';
        temp[k+1] = '1';
        temp[k+2] = '0';
        temp[k+3] = '1';
    }
    else if (num == 6)
    {
        temp[k] = '0';
        temp[k+1] = '1';
        temp[k+2] = '1';
        temp[k+3] = '0';
    }
    else if (num == 7)
    {
        temp[k] = '0';
        temp[k+1] = '1';
        temp[k+2] = '1';
        temp[k+3] = '1';
    }
    else if (num == 8)
    {
        temp[k] = '1';
        temp[k+1] = '0';
        temp[k+2] = '0';
        temp[k+3] = '0';
    }
    else if (num == 9)
    {
        temp[k] = '1';
        temp[k+1] = '0';
        temp[k+2] = '0';
        temp[k+3] = '1';
    }
    else if (num == 10)
    {
        temp[k] = '1';
        temp[k+1] = '0';
        temp[k+2] = '1';
        temp[k+3] = '0';
    }
    else if (num == 11)
    {
        temp[k] = '1';
        temp[k+1] = '0';
        temp[k+2] = '1';
        temp[k+3] = '1';
    }
    else if (num == 12)
    {
        temp[k] = '1';
        temp[k+1] = '1';
        temp[k+2] = '0';
        temp[k+3] = '0';
    }
    else if (num == 13)
    {
        temp[k] = '1';
        temp[k+1] = '1';
        temp[k+2] = '0';
        temp[k+3] = '1';
    }
    else if (num == 14)
    {
        temp[k] = '1';
        temp[k+1] = '1';
        temp[k+2] = '1';
        temp[k+3] = '0';
    }
    else
    {
        temp[k] = '1';
        temp[k+1] = '1';
        temp[k+2] = '1';
        temp[k+3] = '1';
    }
}


/* permSbox: permutes the results of the s-box calculations.
 Arguments:
	arr-pointer to the array containing the results of the S-boxes
 */
void permSbox (char *arr)
{
    int i;
    char *temp = malloc(33 * sizeof(char));
    
    temp[0] = arr[15];
    temp[1] = arr[6];
    temp[2] = arr[19];
    temp[3] = arr[20];
    temp[4] = arr[28];
    temp[5] = arr[11];
    temp[6] = arr[27];
    temp[7] = arr[16];
    temp[8] = arr[0];
    temp[9] = arr[14];
    temp[10] = arr[22];
    temp[11] = arr[25];
    temp[12] = arr[4];
    temp[13] = arr[17];
    temp[14] = arr[30];
    temp[15] = arr[9];
    temp[16] = arr[1];
    temp[17] = arr[7];
    temp[18] = arr[23];
    temp[19] = arr[13];
    temp[20] = arr[31];
    temp[21] = arr[26];
    temp[22] = arr[2];
    temp[23] = arr[8];
    temp[24] = arr[18];
    temp[25] = arr[12];
    temp[26] = arr[29];
    temp[27] = arr[5];
    temp[28] = arr[21];
    temp[29] = arr[10];
    temp[30] = arr[3];
    temp[31] = arr[24];
    temp[32] = '\0';
    
    for (i = 0; i <= 32; i++)
        arr[i] = temp[i];
    
    
    free(temp);
}


/* sboxes: function that returns the value of the specified s-Box.
 Arguments:
	row-value of the row of the sbox (0-3)
	col-value of the column of the sbox (0-15)
	box-value of which s-box to use (1-8)
Returns the value of the s-box.
 */
int sboxes (int row, int col, int box)
{
    int val = 0;
    int sbox1[4][16] = {{14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7},{0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8},
        {4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0},{15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13}};
    int sbox2[4][16] = {{15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10},{3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5},
        {0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15},{13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9}};
    int sbox3[4][16] = {{10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8},{13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1},
        {13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7},{1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12}};
    int sbox4[4][16] = {{7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15},{13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9},
        {10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4},{3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14}};
    int sbox5[4][16] = {{2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9},{14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6},
        {4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14},{11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3}};
    int sbox6[4][16] = {{12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11},{10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8},
        {9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6},{4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13}};
    int sbox7[4][16] = {{4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},{13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},
        {1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},{6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12}};
    int sbox8[4][16] = {{13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7},{1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2},
        {7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8},{2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}};
    
    switch (box)
    {
        case 1:
            val = sbox1[row][col];
            break;
        case 2:
            val = sbox2[row][col];
            break;
        case 3:
            val = sbox3[row][col];
            break;
        case 4:
            val = sbox4[row][col];
            break;
        case 5:
            val = sbox5[row][col];
            break;
        case 6:
            val = sbox6[row][col];
            break;
        case 7:
            val = sbox7[row][col];
            break;
        case 8:
            val = sbox8[row][col];
            break;
        default:
            break;
    }
    return val;
}  

/* rc: determines the row and column for 
 the s-boxes by looking at the bitwise array.
 Arguments:
	arr-pointer to the bitwise array to s-box
	start-the index of the bitwise array to begin at
	end-the index of the bitwise array to end at
	row-pointer to where to store the row value
	col-pointer to where to store the column value
 */
void rc (char *arr, int start, int end, int *row, int *col)
{
    
    if (arr[start] == '0' && arr[end] == '0')
        *row = 0;
    else if (arr[start] == '0' && arr[end] == '1')
        *row = 1;
    else if (arr[start] == '1' && arr[end] == '0')
        *row = 2;
    else 
        *row = 3;
    
    if (arr[start+1] == '0' && arr[start+2] == '0' && arr[start+3] == '0' && arr[start+4] == '0')
        *col = 0;
    else if (arr[start+1] =='0' && arr[start+2] == '0' && arr[start+3] == '0' && arr[start+4] == '1')
        *col = 1;
    else if (arr[start+1] =='0' && arr[start+2] == '0' && arr[start+3] == '1' && arr[start+4] == '0')
        *col = 2;
    else if (arr[start+1] =='0' && arr[start+2] == '0' && arr[start+3] == '1' && arr[start+4] == '1')
        *col = 3;
    else if (arr[start+1] =='0' && arr[start+2] == '1' && arr[start+3] == '0' && arr[start+4] == '0')
        *col = 4;
    else if (arr[start+1] =='0' && arr[start+2] == '1' && arr[start+3] == '0' && arr[start+4] == '1')
        *col = 5;
    else if (arr[start+1] =='0' && arr[start+2] == '1' && arr[start+3] == '1' && arr[start+4] == '0')
        *col = 6;
    else if (arr[start+1] =='0' && arr[start+2] == '1' && arr[start+3] == '1' && arr[start+4] == '1')
        *col = 7;
    else if (arr[start+1] =='1' && arr[start+2] == '0' && arr[start+3] == '0' && arr[start+4] == '0')
        *col = 8;
    else if (arr[start+1] =='1' && arr[start+2] == '0' && arr[start+3] == '0' && arr[start+4] == '1')
        *col = 9;
    else if (arr[start+1] =='1' && arr[start+2] == '0' && arr[start+3] == '1' && arr[start+4] == '0')
        *col = 10;
    else if (arr[start+1] =='1' && arr[start+2] == '0' && arr[start+3] == '1' && arr[start+4] == '1')
        *col = 11;
    else if (arr[start+1] =='1' && arr[start+2] == '1' && arr[start+3] == '0' && arr[start+4] == '0')
        *col = 12;
    else if (arr[start+1] =='1' && arr[start+2] == '1' && arr[start+3] == '0' && arr[start+4] == '1')
        *col = 13;
    else if (arr[start+1] =='1' && arr[start+2] == '1' && arr[start+3] == '1' && arr[start+4] == '0')
        *col = 14;
    else
        *col = 15;
}



/* exor: Performs the exclusive or operation to two arrays
Arguments:
	one-pointer to first bitwise array to XOR
	two-pointer to second bitwise array to XOR
	amount-the length of the arrays to XOR to
 */
void exor (char *one, char *two, int amount)
{
    int i;
    for (i = 0; i < amount; i++)
    {
        if((one[i] == '0' && two[i] == '0') || (one[i] == '1' && two[i] == '1'))
            one[i] = '0';
        else
            one[i] = '1';
    }
}

/* sec_perm: Permutes two of the keys
 from 56 bits to 48 bits.
 Arguments:
	perm_one-pointer of the first key to permute
	perm_two-pointer of the second key to permute
 */
void sec_perm (char *perm_one, char *perm_two)
{
    perm_two[0] = perm_one[13];
    perm_two[1] = perm_one[16];
    perm_two[2] = perm_one[10];
    perm_two[3] = perm_one[23];
    perm_two[4] = perm_one[0];
    perm_two[5] = perm_one[4];
    perm_two[6] = perm_one[2];
    perm_two[7] = perm_one[27];
    perm_two[8] = perm_one[14];
    perm_two[9] = perm_one[5];
    perm_two[10] = perm_one[20];
    perm_two[11] = perm_one[9];
    perm_two[12] = perm_one[22];
    perm_two[13] = perm_one[18];
    perm_two[14] = perm_one[11];
    perm_two[15] = perm_one[3];
    perm_two[16] = perm_one[25];
    perm_two[17] = perm_one[7];
    perm_two[18] = perm_one[15];
    perm_two[19] = perm_one[6];
    perm_two[20] = perm_one[26];
    perm_two[21] = perm_one[19];
    perm_two[22] = perm_one[12];
    perm_two[23] = perm_one[1];
    perm_two[24] = perm_one[40];
    perm_two[25] = perm_one[51];
    perm_two[26] = perm_one[30];
    perm_two[27] = perm_one[36];
    perm_two[28] = perm_one[46];
    perm_two[29] = perm_one[54];
    perm_two[30] = perm_one[29];
    perm_two[31] = perm_one[39];
    perm_two[32] = perm_one[50];
    perm_two[33] = perm_one[44];
    perm_two[34] = perm_one[32];
    perm_two[35] = perm_one[47];
    perm_two[36] = perm_one[43];
    perm_two[37] = perm_one[48];
    perm_two[38] = perm_one[38];
    perm_two[39] = perm_one[55];
    perm_two[40] = perm_one[33];
    perm_two[41] = perm_one[52];
    perm_two[42] = perm_one[45];
    perm_two[43] = perm_one[41];
    perm_two[44] = perm_one[49];
    perm_two[45] = perm_one[35];
    perm_two[46] = perm_one[28];
    perm_two[47] = perm_one[31];
    perm_two[48] = '\0';
}


/* expansion: expands the right half of the shuffled plaintext into 48 bits.
 Arguments:
	textR-pointer to the right half of the shuffled plaintext
	exp-pointer to the expanded 48 bit array
 */
void expansion (char *textR, char *exp)
{
    exp[0] = textR[31];
    exp[1] = textR[0];
    exp[2] = textR[1];
    exp[3] = textR[2];
    exp[4] = textR[3];
    exp[5] = textR[4];
    exp[6] = textR[3];
    exp[7] = textR[4];
    exp[8] = textR[5];
    exp[9] = textR[6];
    exp[10] = textR[7];
    exp[11] = textR[8];
    exp[12] = textR[7];
    exp[13] = textR[8];
    exp[14] = textR[9];
    exp[15] = textR[10];
    exp[16] = textR[11];
    exp[17] = textR[12];
    exp[18] = textR[11];
    exp[19] = textR[12];
    exp[20] = textR[13];
    exp[21] = textR[14];
    exp[22] = textR[15];
    exp[23] = textR[16];
    exp[24] = textR[15];
    exp[25] = textR[16];
    exp[26] = textR[17];
    exp[27] = textR[18];
    exp[28] = textR[19];
    exp[29] = textR[20];
    exp[30] = textR[19];
    exp[31] = textR[20];
    exp[32] = textR[21];
    exp[33] = textR[22];
    exp[34] = textR[23];
    exp[35] = textR[24];
    exp[36] = textR[23];
    exp[37] = textR[24];
    exp[38] = textR[25];
    exp[39] = textR[26];
    exp[40] = textR[27];
    exp[41] = textR[28];
    exp[42] = textR[27];
    exp[43] = textR[28];
    exp[44] = textR[29];
    exp[45] = textR[30];
    exp[46] = textR[31];
    exp[47] = textR[0];
    exp[48] = '\0';
    
}


/* left_shift: shifts the key left by the amount specified (1 or 2 bits)
Arguments:
	subkey-the pointer to the subkey to shift
	amount-integer value of how many bits to shift: 1 or 2
 */
void left_shift (char *subkey, int amount)
{
    int i;
    int j = 0;
    char *temp = malloc (29 * sizeof(char));
    for (i = amount; i < 29; i++)
    {
        temp[j] = subkey[i];
        j++;
    }
    if (amount == 2)
    {
        temp[26] = subkey[0];
        temp[27] = subkey[1];
    }
    else
        temp[27] = subkey[0];
    temp[28] = '\0';
    
    for (i = 0;i < 29; i++)
    {
        subkey[i] = temp[i];
    }
    free(temp);
}


/* combine: combines the two sides of the subkey into the 56 bit sub key
Arguments:
	arrl: the pointer to the left subkey array
	arrr: the pointer to the right subkey array
	sub: the pointer to the array which will hold the complete subkey
 */
void combine (char *arrl, char *arrr, char *sub)
{
    int i;
    int j;
    for (i = 0; i < 56; i++)
      {
        if (i < 28)
          sub[i] = arrl[i];
        else
        {
            j = i - 28;
            sub[i] = arrr[j];
        }
      }
    sub[56] = '\0';
}


/* subkey: generates the 56 bit sub key - the right and left halves are 28 bits each
 Arguments:
	text-pointer to the array which contains the 64-bit key
	subL-pointer to the array which holds the left subkey
	subR-pointer to the array which holds the right subkey
 */
void subkey (char *text, char *subL, char *subR)
{

    /* left sub key */
    subL[0] = text[56];
    subL[1] = text[48];
    subL[2] = text[40];
    subL[3] = text[32];
    subL[4] = text[24];
    subL[5] = text[16];
    subL[6] = text[8];
    subL[7] = text[0];
    subL[8] = text[57];
    subL[9] = text[49];
    subL[10] = text[41];
    subL[11] = text[33];
    subL[12] = text[25];
    subL[13] = text[17];
    subL[14] = text[9];
    subL[15] = text[1];
    subL[16] = text[58];
    subL[17] = text[50];
    subL[18] = text[42];
    subL[19] = text[34];
    subL[20] = text[26];
    subL[21] = text[18];
    subL[22] = text[10];
    subL[23] = text[2];
    subL[24] = text[59];
    subL[25] = text[51];
    subL[26] = text[43];
    subL[27] = text[35];
    subL[28] = '\0';
    
    /* right sub key */
    subR[0] = text[62];
    subR[1] = text[54];
    subR[2] = text[46];
    subR[3] = text[38];
    subR[4] = text[30];
    subR[5] = text[22];
    subR[6] = text[14];
    subR[7] = text[6];
    subR[8] = text[61];
    subR[9] = text[53];
    subR[10] = text[45];
    subR[11] = text[37];
    subR[12] = text[29];
    subR[13] = text[21];
    subR[14] = text[13];
    subR[15] = text[5];
    subR[16] = text[60];
    subR[17] = text[52];
    subR[18] = text[44];
    subR[19] = text[36];
    subR[20] = text[28];
    subR[21] = text[20];
    subR[22] = text[12];
    subR[23] = text[4];
    subR[24] = text[27];
    subR[25] = text[19];
    subR[26] = text[11];
    subR[27] = text[3];
    subR[28] = '\0';
}

/* init_perm: Performs the initial permutation of the 
 text. The array positions are all n-1
 (because the permutation goes 1 - 64).
 Arguments:
	text-pointer to array which contains hexadecimal values
	tempL-pointer to the array which stores the left half of the perm
	tempR-pointer to the array which stores the right half of the perm
 */
void init_perm (char *text, char *tempL, char *tempR)
{
    /* the left half of the permutation */
    tempL[0] = text[57];
    tempL[1] = text[49];
    tempL[2] = text[41];
    tempL[3] = text[33];
    tempL[4] = text[25];
    tempL[5] = text[17];
    tempL[6] = text[9];
    tempL[7] = text[1];
    tempL[8] = text[59];
    tempL[9] = text[51];
    tempL[10] = text[43];
    tempL[11] = text[35];
    tempL[12] = text[27];
    tempL[13] = text[19];
    tempL[14] = text[11];
    tempL[15] = text[3];
    tempL[16] = text[61];
    tempL[17] = text[53];
    tempL[18] = text[45];
    tempL[19] = text[37];
    tempL[20] = text[29];
    tempL[21] = text[21];
    tempL[22] = text[13];
    tempL[23] = text[5];
    tempL[24] = text[63];
    tempL[25] = text[55];
    tempL[26] = text[47];
    tempL[27] = text[39];
    tempL[28] = text[31];
    tempL[29] = text[23];
    tempL[30] = text[15];
    tempL[31] = text[7];
    tempL[32] = '\0';

    /* the right half of the permutation */
    tempR[0] = text[56];
    tempR[1] = text[48];
    tempR[2] = text[40];
    tempR[3] = text[32];
    tempR[4] = text[24];
    tempR[5] = text[16];
    tempR[6] = text[8];
    tempR[7] = text[0];
    tempR[8] = text[58];
    tempR[9] = text[50];
    tempR[10] = text[42];
    tempR[11] = text[34];
    tempR[12] = text[26];
    tempR[13] = text[18];
    tempR[14] = text[10];
    tempR[15] = text[2];
    tempR[16] = text[60];
    tempR[17] = text[52];
    tempR[18] = text[44];
    tempR[19] = text[36];
    tempR[20] = text[28];
    tempR[21] = text[20];
    tempR[22] = text[12];
    tempR[23] = text[4];
    tempR[24] = text[62];
    tempR[25] = text[54];
    tempR[26] = text[46];
    tempR[27] = text[38];
    tempR[28] = text[30];
    tempR[29] = text[22];
    tempR[30] = text[14];
    tempR[31] = text[6];
    tempR[32] = '\0';
}


/* make_bits: takes the string representation of a hexadecimal number 
 and turn it into an array of the bits
 Ex: ([0][1][0][0] = 4)
 Arguments:
	text-pointer to the array which contains the hexadecimal values
	temp-pointer to array which contains the bitwise representation of the hex
 */
void make_bits (char *text, char *temp)
{
    int i = strlen (text);
    int j = 0;
    int k = 0;
    
    while (j < i)
    {
        
        if (text[j] == '0')
        {
            temp[k] = '0';
            temp[k+1] = '0';
            temp[k+2] = '0';
            temp[k+3] = '0';
        }
        else if (text[j] == '1')
        {
            temp[k] = '0';
            temp[k+1] = '0';
            temp[k+2] = '0';
            temp[k+3] = '1';
        }
        else if (text[j] == '2')
        {
            temp[k] = '0';
            temp[k+1] = '0';
            temp[k+2] = '1';
            temp[k+3] = '0';
        }
        else if (text[j] == '3')
        {
            temp[k] = '0';
            temp[k+1] = '0';
            temp[k+2] = '1';
            temp[k+3] = '1';
        }
        else if (text[j] == '4')
        {
            temp[k] = '0';
            temp[k+1] = '1';
            temp[k+2] = '0';
            temp[k+3] = '0';
        }
        else if (text[j] == '5')
        {
            temp[k] = '0';
            temp[k+1] = '1';
            temp[k+2] = '0';
            temp[k+3] = '1';
        }
        else if (text[j] == '6')
        {
            temp[k] = '0';
            temp[k+1] = '1';
            temp[k+2] = '1';
            temp[k+3] = '0';
        }
        else if (text[j] == '7')
        {
            temp[k] = '0';
            temp[k+1] = '1';
            temp[k+2] = '1';
            temp[k+3] = '1';  
        }
        else if (text[j] == '8')
        {
            temp[k] = '1';
            temp[k+1] = '0';
            temp[k+2] = '0';
            temp[k+3] = '0';
        }
        else if (text[j] == '9') 
        {
            temp[k] = '1';
            temp[k+1] = '0';
            temp[k+2] = '0';
            temp[k+3] = '1';
        }
        else if (text[j] == 'A' || text[j] == 'a')
        {
            temp[k] = '1';
            temp[k+1] = '0';
            temp[k+2] = '1';
            temp[k+3] = '0';
        }
        else if (text[j] == 'B' || text[j] == 'b')
        {
            temp[k] = '1';
            temp[k+1] = '0';
            temp[k+2] = '1';
            temp[k+3] = '1';
        }
        else if (text[j] == 'C' || text[j] == 'c')
        {
            temp[k] = '1';
            temp[k+1] = '1';
            temp[k+2] = '0';
            temp[k+3] = '0';
        }
        else if (text[j] == 'D' || text[j] == 'd')
        {
            temp[k] = '1';
            temp[k+1] = '1';
            temp[k+2] = '0';
            temp[k+3] = '1';
        }
        else if (text[j] == 'E' || text[j] == 'e')
        {
            temp[k] = '1';
            temp[k+1] = '1';
            temp[k+2] = '1';
            temp[k+3] = '0';
        }
        else if (text[j] == 'F' || text[j] == 'f')
        {
            temp[k] = '1';
            temp[k+1] = '1';
            temp[k+2] = '1';
            temp[k+3] = '1';
        }
        else
        {
            printf("Entered text not in hexadecimal: %c\n", text[j]);
            exit(-1);
        }
        k += 4;
        j += 1;
    }
    temp[65] = '\0';
}

/* main */
int main (int argc, char *argv[])
{
    char line[LINE_MAX];
    FILE *fp;
    char *token;
    int i = 0;
    int count = 0;
    
    fp = fopen ("input.txt", "r");
    
    if (fp == NULL)
    {
        printf ("Failed to open file input.txt for reading\n");
        return 1;
    }
    
    /* read in the file line by line and tokenize the numbers
     to know how many entries there are in the file */
    while (fgets(line, LINE_MAX, fp) != NULL)
    {
        token = (char *) strtok (line, " \t\n");
        while (token != NULL)
        {
            token = strtok (NULL, " \t\n");
            count++;
        }
    }
    
    /* close the file so that it can be read from again */
    //close (fp);
    if ((count%2) != 0)
    {
        printf("Not the same amount of plaintext and keys!\n");
        return 1;
    }
    
    //char *arr[count];
    
    
    fp = fopen ("input.txt", "r");
    
    /* read in the file line by line and tokenize each number
     store it into an array */
    while (fgets(line, LINE_MAX, fp) != NULL)
    {
        char *key = malloc(17 * sizeof(char));
        char *plaintext = malloc(17 * sizeof(char));
        
        key = (char *) strtok (line, " \t\n");
        plaintext = strtok (NULL, " \t\n");
        
        key[16] = '\0';
        plaintext[16] = '\0';
        
        char *bit = malloc(65 * sizeof(char));
        char *subbit = malloc(65 * sizeof(char));
        
        char *left = malloc(33 * sizeof(char));
        char *right = malloc(33 * sizeof(char));
        char *exp = malloc(49 * sizeof(char));
        
        char *subl = malloc(29 * sizeof(char));
        char *subr = malloc(29 * sizeof(char));
        
        char *skey = malloc(57 * sizeof(char));
        char *lilsub = malloc(49 * sizeof(char));
        
        int amount;
        int row1, row2, row3, row4, row5, row6, row7, row8;
        int col1, col2, col3, col4, col5, col6, col7, col8;
        int s1, s2, s3, s4, s5, s6, s7, s8;
        char *permS = malloc(33 * sizeof(char));
        
        char *temp = malloc (33 * sizeof(char));
        char *tempR = malloc(33 * sizeof(char));
        char *final = malloc(65 * sizeof(char));
        char *cipherText = malloc(17 * sizeof(char));
        
        int k;
        
        make_bits(plaintext, bit);
        make_bits(key, subbit);
            
        init_perm(bit, left, right);
            
        subkey(subbit, subl, subr);
            
        for(k = 0; k < 16; k++)
        { 
            for(i = 0; i < 33; i++)
                tempR[i] = right[i];
                
            /*change the 2nd permeter each time*/
            if ((k == 0) || (k == 1 )|| (k == 8) || (k == 15))
                amount = 1;
            else
                amount = 2;
                
            left_shift(subl, amount);
            left_shift(subr, amount);
                
                
            combine(subl, subr, skey);
                
            sec_perm(skey, lilsub);
                
            expansion(right, exp);
                
                
            exor(exp, lilsub, 48);
                
            /*the sbox calculations*/ 
            rc(exp, 0, 5, &row1, &col1);
            s1 = sboxes(row1, col1, 1);
            sBits(permS, 0, s1);
            rc(exp, 6, 11,&row2, &col2);
            s2 = sboxes(row2, col2, 2);
            sBits(permS, 4, s2);
            rc(exp, 12, 17,&row3, &col3);
            s3 = sboxes(row3, col3, 3);
            sBits(permS, 8, s3);
            rc(exp, 18, 23,&row4, &col4);
            s4 = sboxes(row4, col4, 4);
            sBits(permS, 12, s4);
            rc(exp, 24, 29,&row5, &col5);
            s5 = sboxes(row5, col5, 5);
            sBits(permS, 16, s5);
            rc(exp, 30, 35,&row6, &col6);
            s6 = sboxes(row6, col6, 6);
            sBits(permS, 20, s6);
            rc(exp, 36, 41,&row7, &col7);
            s7 = sboxes(row7, col7, 7);
            sBits(permS, 24, s7);
            rc(exp, 42, 47,&row8, &col8);
            s8 = sboxes(row8, col8, 8);
            sBits(permS, 28, s8);
            permSbox(permS);
                
                
            exor(left, permS, 32); 
            /* put the right into a temp array
                for later use
            */
            /*the right becomes the left */
            for (i =0; i < 32; i++)
                right[i] = left[i];
                
            /* copy the temp array into the
                left side
            */
            for (i = 0; i < 32; i++)
                left[i] = tempR[i];
                
                
            /* call the function to change the strings into 
             binary numbers */
                
            if (k == 15)
            {  
                /* swap the sides on the last round of decryption */
                for (i = 0; i < 32; i++)
                    temp[i] = right[i];
                for (i = 0; i < 32; i++)
                    right[i] = left[i];
                for (i = 0; i < 32; i++)
                    left[i] = temp[i];
                    
                for (i = 0; i < 32; i++)
                {
                    final[i] = left[i];
                    final[i+32] = right[i];
                }
                    
                final_perm(final);
                cipher(final, cipherText);
                    
                printf("%s\n", cipherText);
            }
        }
        
        free(bit);
        free(subbit);
        free(left);
        free(right);
        free(exp);
        free(subl);
        free(subr);
        free(skey);
        free(lilsub);
        free(permS);
        free(temp);
        free(tempR);
        free(final);
        free(cipherText);

    }
    
    
    return 0;
}
